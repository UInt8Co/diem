import Diem

/// A child label under the hosting domain, or the hosting domain itself (wire label `@`).
public enum HostingTarget: Sendable, Equatable {
  case name(String)
  case apex

  init(wireLabel: String) {
    self = wireLabel == "@" ? .apex : .name(wireLabel)
  }

  var wireLabel: String {
    switch self {
    case .name(let label): label
    case .apex: "@"
    }
  }

  func hostedDomain(at domain: DomainName) throws(ProfileHostingError) -> DomainName {
    let label = wireLabel
    guard validWireLabel(label, domain: domain) else { throw .invalidLabel(label) }
    if label == "@" { return domain }
    guard let hosted = try? DomainName(label + "." + domain.name) else { throw .invalidLabel(label) }
    return hosted
  }
}

extension ProfileHostingClient {
  /// One PUT replaces all claims for this identity under the hosting domain. Defaults
  /// to the first child name, then the apex if listed. A release may use a held name.
  public func publish(_ profile: some DomainNamedProfile, via label: String? = nil,
    proofs: [String: [UInt8]] = [:]
  ) async throws {
    try await publish(profile, via: publicationTarget(profile, label: label), proofs: proofs)
  }

  /// Publishes through an explicit child name or apex, sending any supplied proofs.
  public func publish(_ profile: some DomainNamedProfile, via target: HostingTarget,
    proofs: [String: [UInt8]] = [:]
  ) async throws {
    let response = try await send(publication(profile, via: target, proofs: proofs))
    try accept(response, for: profile)
  }

  /// Sends `proofs`, then retries once on proof-required, solving exactly the labels listed
  /// by the server.
  public func publish(_ profile: some DomainNamedProfile, via label: String? = nil,
    proofs initial: [String: [UInt8]] = [:], solver: some ProofOfWorkSolver
  ) async throws {
    try await publish(profile, via: publicationTarget(profile, label: label), proofs: initial,
      solver: solver)
  }

  /// Retries publication once on proof-required, including proofs for the apex label `@`.
  public func publish(_ profile: some DomainNamedProfile, via target: HostingTarget,
    proofs initial: [String: [UInt8]] = [:], solver: some ProofOfWorkSolver
  ) async throws {
    let response = try await send(publication(profile, via: target, proofs: initial))
    if let proofs = try await solvedProofs(for: response, profile: profile, initial: initial,
      solver: solver)
    {
      try await publish(profile, via: target, proofs: proofs)
      return
    }
    try accept(response, for: profile)
  }

  /// Publishes `profile` and moves `succession.predecessor`'s names at this host to it, in
  /// one request to a name the predecessor holds (`target`).
  ///
  /// The host must list `"succession": true` in its policy; otherwise this throws
  /// ``ProfileHostingError/successionUnsupported`` before sending the transfer. A successor
  /// that is not the profile's identity key throws
  /// ``ProfileHostingError/successionMismatch``, and a body over
  /// ``HostingSuccession/maximumBytes`` throws ``ProfileHostingError/tooLarge``. Names the
  /// predecessor held need no proof; supply proofs for the profile's other new names.
  /// Names the profile does not list are released. Repeating an accepted transfer succeeds
  /// again, so an unanswered one is retried with the same bytes.
  public func transfer(_ profile: some DomainNamedProfile, succession: IdentitySuccession,
    via target: HostingTarget, proofs: [String: [UInt8]] = [:]
  ) async throws {
    let request = try await transferRequest(profile, succession: succession, via: target,
      proofs: proofs)
    try accept(try await send(request), for: profile)
  }

  /// Transfers as ``transfer(_:succession:via:proofs:)``, retrying once on proof-required
  /// like ``publish(_:via:proofs:solver:)``.
  public func transfer(_ profile: some DomainNamedProfile, succession: IdentitySuccession,
    via target: HostingTarget, proofs initial: [String: [UInt8]] = [:],
    solver: some ProofOfWorkSolver
  ) async throws {
    let request = try await transferRequest(profile, succession: succession, via: target,
      proofs: initial)
    let response = try await send(request)
    if let proofs = try await solvedProofs(for: response, profile: profile, initial: initial,
      solver: solver)
    {
      var retry = request
      retry.headers["Diem-Hosting-Proof"] = try hostingProofHeader(proofs)
      try accept(try await send(retry), for: profile)
      return
    }
    try accept(response, for: profile)
  }

  /// The proofs to retry with when `response` is a valid proof-required refusal, nil when
  /// it is no refusal at all; any other refusal throws.
  private func solvedProofs(for response: HostingHTTPResponse,
    profile: some DomainNamedProfile, initial: [String: [UInt8]],
    solver: some ProofOfWorkSolver
  ) async throws -> [String: [UInt8]]? {
    guard response.status == 403 else { return nil }
    let problem = try HostingProblem(response: response)
    guard problem.code == .proofRequired else { throw ProfileHostingError.problem(problem) }
    let hosted = labels(in: profile)
    var seen: Set<String> = []
    // Validate the entire refusal before spending work on any label.
    for item in problem.labels {
      guard hosted.contains(item.label), seen.insert(item.label).inserted,
        item.reason == "proof-required"
      else { throw ProfileHostingError.invalidResponse }
      if let bits = item.requiredBits, !(0...Int64(maximumRequiredBits)).contains(bits) {
        throw ProfileHostingError.unsolvable(item.label)
      }
      if item.label == "@", item.requiredBits == nil {
        throw ProfileHostingError.unsolvable(item.label)
      }
    }
    var fallback: HostingPolicy?
    if problem.labels.contains(where: { $0.requiredBits == nil }) {
      fallback = try await policy()
    }
    var requirements: [(String, Int64)] = []
    for item in problem.labels {
      guard let bits = item.requiredBits ?? fallback?.requiredBits(for: item.label).map(Int64.init),
        (0...Int64(maximumRequiredBits)).contains(bits)
      else { throw ProfileHostingError.unsolvable(item.label) }
      requirements.append((item.label, bits))
    }
    var proofs = initial
    for (name, bits) in requirements {
      proofs[name] = try await solve(label: name, identity: profile.id, bits: bits, solver: solver)
    }
    return proofs
  }

  private func transferRequest(_ profile: some DomainNamedProfile,
    succession: IdentitySuccession, via target: HostingTarget, proofs: [String: [UInt8]]
  ) async throws -> HostingHTTPRequest {
    try checkListedLabels(profile)
    guard succession.successor.id == profile.id else {
      throw ProfileHostingError.successionMismatch
    }
    let body: HostingSuccession
    do { body = try HostingSuccession(succession: succession, profile: profile) }
    catch { throw ProfileHostingError.tooLarge }
    let url = try transferURL(target)
    guard try await policy().succession else { throw ProfileHostingError.successionUnsupported }
    var headers = ["Content-Type": "application/cbor"]
    if !proofs.isEmpty {
      headers["Diem-Hosting-Proof"] = try hostingProofHeader(proofs)
    }
    return try HostingHTTPRequest(method: .put, url: url, headers: headers, body: body.encoding)
  }

  private func publicationTarget(_ profile: some DomainNamedProfile, label: String?)
    throws(ProfileHostingError) -> HostingTarget
  {
    if let label { return HostingTarget(wireLabel: label) }
    guard let target = preferredTarget(in: profile) else { throw .noHostedName }
    return target
  }

  func preferredTarget(in profile: some DomainNamedProfile) -> HostingTarget? {
    let hosted = labels(in: profile)
    if let first = hosted.first(where: { $0 != "@" }) { return .name(first) }
    if let first = hosted.first { return HostingTarget(wireLabel: first) }
    return nil
  }

  private func publication(_ profile: some DomainNamedProfile, via target: HostingTarget,
    proofs: [String: [UInt8]]
  ) throws(ProfileHostingError) -> HostingHTTPRequest {
    let hosted = labels(in: profile)
    try checkListedLabels(profile)
    guard hosted.isEmpty || hosted.contains(target.wireLabel) else { throw .hostNotListed }
    let bytes = profile.encoding
    guard bytes.count <= CBOR.maximumBytes else { throw .tooLarge }
    var headers = ["Content-Type": "application/cbor"]
    if !proofs.isEmpty {
      headers["Diem-Hosting-Proof"] = try hostingProofHeader(proofs)
    }
    return try HostingHTTPRequest(method: .put, url: profileURL(target), headers: headers, body: bytes)
  }

  private func checkListedLabels(_ profile: some DomainNamedProfile) throws(ProfileHostingError) {
    for name in profile.domains where name != domain && name.name.hasSuffix("." + domain.name) {
      guard hostedLabel(name) != nil else { throw .invalidLabel(name.name) }
    }
  }

  private func accept(_ response: HostingHTTPResponse, for profile: some DomainNamedProfile)
    throws(ProfileHostingError)
  {
    try requireSuccess(response)
    let fields = try JSON(response.body).object()
    guard try fields.field("identity").string() == Base64URL.encode(profile.id.bytes),
      try fields.field("revision").unsigned() == profile.revision
    else { throw .publishedMismatch }
    // Require the Published schema, but leave claim ordering to the host.
    for name in try fields.field("domains").array() { _ = try name.string() }
  }
}
