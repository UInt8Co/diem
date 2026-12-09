import Diem
import DiemProfileHostingClient
import DiemSwiftCrypto
import Foundation

/// An in-memory profile host at `id.example` for tests of hosting clients.
///
/// It serves the hosting policy (with apex support), name status and profiles for child
/// names and the apex, and accepts publications under the hosting rules: a profile whose
/// certificates and signature verify, identical re-publication,
/// increasing revisions, first-come claims and proof of work at ``bits`` leading zero bits. Its JSON, proof header and base64url handling are written
/// independently of the client's, so tests exercise the wire format rather than shared code.
///
/// It also accepts name transfers on identity succession
/// (`PUT https://<label>.id.example/.well-known/diem/hosting/succession`, child names only)
/// as the hosting protocol describes them: one atomic move of the predecessor's names, finality for the
/// recorded predecessor, and the legacy cutoff (``Diem/LegacyCutoff``) by the clock the test
/// supplies. From the cutoff it also refuses ordinary publications whose identity key or
/// signing device key is legacy.
public actor FakeProfileHost: HostingHTTPClient {
  /// The default clock reading: one day before ``Diem/LegacyCutoff``, so legacy fixtures
  /// publish.
  public static let start: UInt64 = LegacyCutoff.time - 86_400
  public let domain = "id.example"
  /// Required leading zero bits for every new name.
  public private(set) var bits = 4
  /// Hosted profiles by wire label (`@` for the apex).
  public private(set) var claims: [String: ProfileRecord] = [:]
  /// The latest accepted revision of each identity.
  public private(set) var revisions: [Digest: ProfileRecord] = [:]
  /// Every request received, in order.
  public private(set) var requests: [HostingHTTPRequest] = []
  var limited = false
  var alwaysNeedsProof = false
  var omitBits = false
  var onlyMissing = false
  var acceptsSuccession = true
  /// Recorded transfers: each predecessor's identity ID and its successor's. Never purged.
  public private(set) var successors: [Digest: Digest] = [:]
  private let clock: @Sendable () -> UInt64

  /// A host whose time, in Unix seconds, is what `clock` returns.
  public init(clock: @escaping @Sendable () -> UInt64 = { FakeProfileHost.start }) {
    self.clock = clock
  }

  /// `limited` answers every acceptable publication with `rate-limited`;
  /// `alwaysNeedsProof` refuses every publication with `proof-required`; `omitBits` leaves
  /// required bits out of refusals; `onlyMissing` waives the proof for `alice`; `bits` sets the
  /// required zero bits; `succession: false` advertises no transfer support and answers 404
  /// on the transfer route, like an older host.
  public func configure(limited: Bool = false, alwaysNeedsProof: Bool = false,
    omitBits: Bool = false, onlyMissing: Bool = false, bits: Int = 4, succession: Bool = true
  ) {
    self.bits = bits
    acceptsSuccession = succession
    self.limited = limited
    self.alwaysNeedsProof = alwaysNeedsProof
    self.omitBits = omitBits
    self.onlyMissing = onlyMissing
  }

  public func send(_ request: HostingHTTPRequest) async throws -> HostingHTTPResponse {
    requests.append(request)
    let url = URL(string: request.url)!
    let host = url.host!
    let path = url.path
    if host == domain, request.method == .get {
      if path == "/.well-known/diem/hosting" {
        var policy = Self.policy()
        policy["apex"] = true
        if acceptsSuccession { policy["succession"] = true }
        return Self.json(policy)
      }
      let prefix = "/.well-known/diem/hosting/names/"
      if path.hasPrefix(prefix) {
        let label = String(path.dropFirst(prefix.count))
        return Self.json(["label": label,
          "status": label == "reserved" ? "invalid" : claims[label] == nil ? "available" : "claimed",
          "requiredBits": bits])
      }
    }
    // Transfers go to a child name the predecessor holds; the apex answers none.
    if acceptsSuccession, request.method == .put, path == "/.well-known/diem/hosting/succession",
      host.hasSuffix("." + domain)
    {
      let label = String(host.dropLast(domain.count + 1))
      guard !label.contains(".") else { return .init(status: 404) }
      return await transfer(request, at: label)
    }
    guard host == domain || host.hasSuffix("." + domain),
      path == "/.well-known/diem/profile.cbor" else {
      return .init(status: 404)
    }
    let label = host == domain ? "@" : String(host.dropLast(domain.count + 1))
    guard !label.contains(".") else { return .init(status: 404) }
    if request.method == .get || request.method == .head {
      guard let profile = claims[label] else { return .init(status: 404) }
      return .init(status: 200, body: request.method == .head ? [] : profile.encoding)
    }
    guard let profile = await verified(request.body ?? []) else {
      return problem("invalid-profile", status: 422)
    }
    let names = hostedNames(profile)
    if successors[profile.id] != nil { return problem("identity-succeeded", status: 409) }
    if LegacyCutoff.isClosed(at: clock()), isLegacy(profile) {
      return problem("legacy-algorithm", status: 422)
    }
    guard names.contains(label) || (names.isEmpty && claims[label]?.id == profile.id) else {
      return problem("host-not-listed", status: 422)
    }
    if let previous = revisions[profile.id] {
      if previous == profile { return published(profile, names: names) }
      if previous.revision >= profile.revision { return problem("stale-revision", status: 409) }
    }
    let taken = names.filter { claims[$0] != nil && claims[$0]?.id != profile.id }
    if !taken.isEmpty { return problem("name-taken", status: 409, labels: taken) }
    guard let proofs = proofs(request) else {
      return problem("proof-required", status: 403, labels: names)
    }
    let missing = names.filter { name in
      claims[name]?.id != profile.id && !proved(name, for: profile.id, by: proofs)
    }
    if !missing.isEmpty || alwaysNeedsProof {
      return problem("proof-required", status: 403, labels: missing.isEmpty ? names : missing)
    }
    if limited { return problem("rate-limited", status: 429) }
    claims = claims.filter { $0.value.id != profile.id }
    for name in names { claims[name] = profile }
    revisions[profile.id] = profile
    return published(profile, names: names)
  }

  /// Section 3.5 of the hosting protocol, in memory.
  func transfer(_ request: HostingHTTPRequest, at label: String) async -> HostingHTTPResponse {
    // The body is decoded here rather than with the client's HostingSuccession.
    guard let body = request.body,
      let map = try? CBOR(decoding: body).recordValue(requiredKeys: 0..<4),
      map[0] == .text("Diem/hosting-succession"), map[1] == .unsigned(1),
      let successionBytes = try? map[2]!.bytesValue(),
      let profileBytes = try? map[3]!.bytesValue(),
      let succession = try? await IdentitySuccession(verifying: successionBytes,
        using: SwiftCryptoBackend()),
      let candidate = try? ProfileRecord(encoding: profileBytes),
      succession.successor.id == candidate.id
    else { return problem("invalid-succession", status: 422) }
    guard let profile = await verified(profileBytes) else {
      return problem("invalid-profile", status: 422)
    }
    let predecessor = succession.predecessor.id
    let names = hostedNames(profile)
    if successors[predecessor] == profile.id, revisions[profile.id] == profile {
      return published(profile, names: names)
    }
    if successors[predecessor] != nil || successors[profile.id] != nil {
      return problem("identity-succeeded", status: 409)
    }
    guard revisions[predecessor] != nil, claims[label]?.id == predecessor else {
      return problem("invalid-succession", status: 422)
    }
    if LegacyCutoff.isClosed(at: clock()) {
      if succession.predecessor.key.algorithm.isLegacy {
        return problem("succession-closed", status: 403)
      }
      if isLegacy(profile) { return problem("legacy-algorithm", status: 422) }
    }
    if let previous = revisions[profile.id], previous.revision >= profile.revision {
      return problem("stale-revision", status: 409)
    }
    let holders: Set<Digest> = [predecessor, profile.id]
    let taken = names.filter { claims[$0].map { !holders.contains($0.id) } ?? false }
    if !taken.isEmpty { return problem("name-taken", status: 409, labels: taken) }
    guard let proofs = proofs(request) else {
      return problem("proof-required", status: 403, labels: names)
    }
    let missing = names.filter { name in
      !(claims[name].map { holders.contains($0.id) } ?? false)
        && !proved(name, for: profile.id, by: proofs)
    }
    if !missing.isEmpty || alwaysNeedsProof {
      return problem("proof-required", status: 403, labels: missing.isEmpty ? names : missing)
    }
    if limited { return problem("rate-limited", status: 429) }
    claims = claims.filter { !holders.contains($0.value.id) }
    revisions[predecessor] = nil
    successors[predecessor] = profile.id
    for name in names { claims[name] = profile }
    revisions[profile.id] = profile
    return published(profile, names: names)
  }

  /// The profile, when it decodes and its certificates and signature verify (at its own
  /// validity's start, so tests keep their own clocks); nil otherwise.
  func verified(_ bytes: [UInt8]) async -> ProfileRecord? {
    guard let profile = try? ProfileRecord(encoding: bytes),
      (try? await profile.verify(using: SwiftCryptoBackend(), at: profile.validity.notBefore)) != nil
    else { return nil }
    return profile
  }

  func hostedNames(_ profile: ProfileRecord) -> [String] {
    profile.domains.map(\.name).filter { $0 == domain || $0.hasSuffix("." + domain) }
      .map { $0 == domain ? "@" : String($0.dropLast(domain.count + 1)) }
  }

  func isLegacy(_ profile: ProfileRecord) -> Bool {
    profile.identityKey.key.algorithm.isLegacy || profile.signer.key.algorithm.isLegacy
  }

  /// The request's proofs by label; nil for a malformed header.
  func proofs(_ request: HostingHTTPRequest) -> [String: [UInt8]]? {
    var proofs: [String: [UInt8]] = [:]
    guard let header = request.headers["Diem-Hosting-Proof"] else { return proofs }
    for entry in header.components(separatedBy: ", ") {
      let pair = entry.components(separatedBy: "=")
      guard pair.count == 2, proofs[pair[0]] == nil else { return nil }
      let value = pair[1].replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
      guard let nonce = Data(base64Encoded: value + String(repeating: "=",
        count: (4 - value.count % 4) % 4)) else { return nil }
      proofs[pair[0]] = Array(nonce)
    }
    return proofs
  }

  func proved(_ name: String, for identity: Digest, by proofs: [String: [UInt8]]) -> Bool {
    if onlyMissing && name == "alice" { return true }
    guard let nonce = proofs[name], (1...64).contains(nonce.count) else { return false }
    let input = Array("diem-profile-hosting-pow-v1\0id.example\0\(name)\0".utf8)
      + identity.bytes + nonce
    return SHA2.sha256(input)[0] >> (8 - bits) == 0
  }

  func published(_ profile: ProfileRecord, names: [String]) -> HostingHTTPResponse {
    Self.json(["identity": Self.base64(profile.id.bytes), "revision": profile.revision,
      "domains": names.sorted().map { $0 == "@" ? domain : $0 + "." + domain }])
  }

  func problem(_ code: String, status: Int, labels: [String] = []) -> HostingHTTPResponse {
    Self.json(["type": "urn:diem:profile-hosting:" + code, "title": code,
      "status": status, "detail": "Refused", "labels": labels.map { label in
        var item: [String: Any] = ["label": label, "reason": code]
        if code == "proof-required" && !omitBits { item["requiredBits"] = bits }
        return item
      }], status: status, headers: status == 429 ? ["rEtRy-AfTeR": "37"] : [:])
  }

  /// Unpadded base64url through Foundation, independent of Diem's codec.
  public static func base64(_ bytes: [UInt8]) -> String {
    Data(bytes).base64EncodedString().replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
  }

  /// A JSON response with sorted keys.
  public static func json(_ object: [String: Any], status: Int = 200,
    headers: [String: String] = [:]
  ) -> HostingHTTPResponse {
    .init(status: status, headers: headers,
      body: Array(try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])))
  }

  /// A child-name hosting policy document.
  public static func policy(domain: String = "id.example", algorithm: String = "sha256-leading-zero-bits-v1",
    base: Int64 = 4, slope: Int64 = 0, length: Int64 = 8
  ) -> [String: Any] {
    ["domain": domain, "labelPattern": "[a-z0-9-]+", "maxClaimsPerIdentity": 3,
      "maxUpdatesPerIdentityPerHour": 12, "claimGraceAfterExpiry": 2_592_000,
      "proofOfWork": ["algorithm": algorithm, "baseBits": base,
        "bitsPerShorterCharacter": slope, "referenceLength": length]]
  }
}
