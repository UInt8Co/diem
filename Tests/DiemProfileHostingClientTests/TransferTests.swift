import Diem
import DiemTesting
import Testing
@testable import DiemProfileHostingClient

/// Name transfers on identity succession, against ``FakeProfileHost``.
@Suite struct TransferTests {
  let domain = try! DomainName("id.example")
  /// One hour before the legacy cutoff.
  let backend = TestBackend(now: LegacyCutoff.time - 3_600)

  func host() -> (FakeProfileHost, ProfileHostingClient<FakeProfileHost>) {
    let backend = backend
    let server = FakeProfileHost(clock: { backend.now })
    return (server, ProfileHostingClient(domain: domain, http: server))
  }

  func identity(_ labels: [String], _ algorithm: PublicKey.Algorithm = .ed25519,
    identityKey: IdentityPrivateKey? = nil
  ) async throws -> TestIdentity {
    let domains = try labels.map { try DomainName($0 + ".id.example") }
    let legacy = algorithm.isLegacy
    let key: IdentityPrivateKey
    if let identityKey { key = identityKey }
    else if legacy { key = try await .restored(algorithm, using: backend) }
    else { key = try await .generate(algorithm, using: backend) }
    let device: DevicePrivateKey = legacy
      ? try await .restored(algorithm, using: backend) : try await .generate(algorithm, using: backend)
    return try await TestIdentity(ProfileFields(domains: domains, applications: [.test: .bytes([1])]),
      identityKey: key, deviceKey: device, using: backend)
  }

  /// A published predecessor holding `held`, and its ML-DSA-65 successor listing `listed`.
  func fixture(held: [String], listed: [String], at client: ProfileHostingClient<FakeProfileHost>,
    predecessor algorithm: PublicKey.Algorithm = .ed25519
  ) async throws -> (TestIdentity, TestIdentity, IdentitySuccession) {
    let predecessor = try await identity(held, algorithm)
    try await client.publish(predecessor.profile, solver: PortableProofOfWorkSolver())
    let key = try await IdentityPrivateKey.generate(using: backend)
    let succession = try await IdentitySuccession(from: predecessor.identityKey!, to: key)
    return (predecessor, try await identity(listed, .mlDSA65, identityKey: key), succession)
  }

  func problem(_ code: HostingProblem.Code, _ body: () async throws -> Void) async {
    do {
      try await body()
      Issue.record("expected \(code.rawValue)")
    } catch let ProfileHostingError.problem(problem) {
      #expect(problem.code == code)
    } catch { Issue.record("unexpected \(error)") }
  }

  @Test func transferMovesEveryNameWithoutProof() async throws {
    let (server, client) = host()
    let (predecessor, successor, succession) = try await fixture(
      held: ["alice", "bob"], listed: ["alice", "bob"], at: client)
    let solver = RecordingSolver()
    try await client.transfer(successor.profile, succession: succession, via: .name("bob"),
      solver: solver)
    #expect(await solver.puzzles.isEmpty)
    let put = try #require(await server.requests.last)
    #expect(put.method == .put)
    #expect(put.url == "https://bob.id.example/.well-known/diem/hosting/succession")
    #expect(put.headers["Content-Type"] == "application/cbor")
    let body = try HostingSuccession(encoding: put.body ?? [])
    #expect(body.succession == succession && body.profile == successor.profile.record)
    #expect(body.encoding == put.body)
    #expect(try await client.profile(at: "alice") == successor.profile.encoding)
    #expect(try await client.profile(at: "bob") == successor.profile.encoding)
    #expect(await server.successors == [predecessor.id: successor.id])
  }

  /// The fake host answers no apex transfer, as the server does, and verifies the
  /// signatures of what it is given.
  @Test func theFakeHostRefusesApexTransfersAndForgedProfiles() async throws {
    let (server, client) = host()
    let (_, successor, succession) = try await fixture(held: ["alice"], listed: ["alice"], at: client)
    let body = try HostingSuccession(succession: succession, profile: successor.profile)
    let apex = try await server.send(.init(method: .put,
      url: "https://id.example/.well-known/diem/hosting/succession", body: body.encoding))
    #expect(apex.status == 404)
    var bytes = successor.profile.encoding
    bytes[bytes.count - 1] ^= 1
    let forged = try ProfileRecord(encoding: bytes)
    let forgedBody = try HostingSuccession(succession: succession, profile: forged)
    let refused = try await server.send(.init(method: .put,
      url: "https://alice.id.example/.well-known/diem/hosting/succession", body: forgedBody.encoding))
    #expect(refused.status == 422 && String(decoding: refused.body, as: UTF8.self).contains("invalid-profile"))
    await problem(.invalidProfile) { try await client.publish(forged) }
    #expect(try await client.profile(at: "alice") != successor.profile.encoding)
  }

  @Test func unlistedNamesAreReleased() async throws {
    let (_, client) = host()
    let (_, successor, succession) = try await fixture(
      held: ["alice", "bob"], listed: ["alice"], at: client)
    try await client.transfer(successor.profile, succession: succession, via: .name("bob"))
    #expect(try await client.profile(at: "alice") == successor.profile.encoding)
    #expect(try await client.profile(at: "bob") == nil)
    #expect(try await client.name("bob").status == .available)
  }

  @Test func aFreeExtraNameNeedsAProof() async throws {
    let (_, client) = host()
    let (_, successor, succession) = try await fixture(
      held: ["alice"], listed: ["alice", "carol"], at: client)
    await problem(.proofRequired) {
      try await client.transfer(successor.profile, succession: succession, via: .name("alice"))
    }
    let solver = RecordingSolver()
    try await client.transfer(successor.profile, succession: succession, via: .name("alice"),
      solver: solver)
    #expect(await solver.puzzles.map(\.label) == ["carol"])
    #expect(await solver.puzzles.first?.identityID == successor.id)
    #expect(try await client.profile(at: "carol") == successor.profile.encoding)
  }

  @Test func aThirdIdentitysNameIsTaken() async throws {
    let (server, client) = host()
    let other = try await identity(["dave"])
    try await client.publish(other.profile, solver: PortableProofOfWorkSolver())
    let (predecessor, successor, succession) = try await fixture(
      held: ["alice"], listed: ["alice", "dave"], at: client)
    await problem(.nameTaken) {
      try await client.transfer(successor.profile, succession: succession, via: .name("alice"),
        solver: PortableProofOfWorkSolver())
    }
    #expect(try await client.profile(at: "alice") == predecessor.profile.encoding)
    #expect(try await client.profile(at: "dave") == other.profile.encoding)
    #expect(await server.successors.isEmpty)
  }

  @Test func aRecordedPredecessorIsFinal() async throws {
    let (_, client) = host()
    let (predecessor, successor, succession) = try await fixture(
      held: ["alice"], listed: ["alice"], at: client)
    try await client.transfer(successor.profile, succession: succession, via: .name("alice"))
    // The predecessor can neither publish again, at a free name, nor transfer elsewhere.
    let next = try await predecessor.updating(ProfileFields(
      domains: [try DomainName("erin.id.example")], applications: [.test: .bytes([2])]))
    await problem(.identitySucceeded) {
      try await client.publish(next, solver: PortableProofOfWorkSolver())
    }
    let other = try await IdentityPrivateKey.generate(using: backend)
    let second = try await IdentitySuccession(from: predecessor.identityKey!, to: other)
    let rival = try await identity(["alice"], .mlDSA65, identityKey: other)
    await problem(.identitySucceeded) {
      try await client.transfer(rival.profile, succession: second, via: .name("alice"))
    }
    #expect(try await client.profile(at: "alice") == successor.profile.encoding)
  }

  @Test func anIdenticalRetryReturnsTheReceipt() async throws {
    let (server, client) = host()
    let (_, successor, succession) = try await fixture(
      held: ["alice"], listed: ["alice"], at: client)
    try await client.transfer(successor.profile, succession: succession, via: .name("alice"))
    try await client.transfer(successor.profile, succession: succession, via: .name("alice"))
    let puts = await server.requests.filter { $0.url.hasSuffix("/hosting/succession") }
    #expect(puts.count == 2 && puts[0] == puts[1])
    #expect(try await client.profile(at: "alice") == successor.profile.encoding)
  }

  @Test func aHostWithoutSupportIsRefusedLocally() async throws {
    let (server, client) = host()
    let (_, successor, succession) = try await fixture(
      held: ["alice"], listed: ["alice"], at: client)
    await server.configure(succession: false)
    #expect(try await client.policy().succession == false)
    let before = await server.requests.count
    await #expect(throws: ProfileHostingError.successionUnsupported) {
      try await client.transfer(successor.profile, succession: succession, via: .name("alice"))
    }
    let after = await server.requests
    #expect(after.count == before + 1 && after.last?.method == .get)
  }

  @Test func aSuccessorThatIsNotTheProfilesKeyIsRefusedLocally() async throws {
    let (server, client) = host()
    let (predecessor, _, succession) = try await fixture(
      held: ["alice"], listed: ["alice"], at: client)
    let before = await server.requests.count
    await #expect(throws: ProfileHostingError.successionMismatch) {
      try await client.transfer(predecessor.profile, succession: succession, via: .name("alice"))
    }
    #expect(await server.requests.count == before)
    #expect(throws: DiemError.identityMismatch) {
      try HostingSuccession(succession: succession, profile: predecessor.profile)
    }
  }

  @Test func theHostRefusesInvalidSuccessions() async throws {
    let (_, client) = host()
    let (_, successor, succession) = try await fixture(
      held: ["alice"], listed: ["alice"], at: client)
    // A name the predecessor does not hold.
    await problem(.invalidSuccession) {
      try await client.transfer(successor.profile, succession: succession, via: .name("zed"),
        solver: PortableProofOfWorkSolver())
    }
    // A predecessor with no profile here.
    let stranger = try await identity(["alice"])
    let key = try await IdentityPrivateKey.generate(using: backend)
    let orphan = try await IdentitySuccession(from: stranger.identityKey!, to: key)
    let orphanProfile = try await identity(["alice"], .mlDSA65, identityKey: key)
    await problem(.invalidSuccession) {
      try await client.transfer(orphanProfile.profile, succession: orphan, via: .name("alice"))
    }
    // A forged predecessor signature.
    var forged = succession.predecessorSignature
    forged[0] ^= 1
    let envelope = try succession.encoding.replacingField(1, .bytes(forged))
    let bad = try IdentitySuccession(encoding: envelope)
    await problem(.invalidSuccession) {
      try await client.transfer(successor.profile, succession: bad, via: .name("alice"))
    }
  }

  @Test func theCutoffClosesLegacyPredecessors() async throws {
    let (_, client) = host()
    let (legacy, successor, succession) = try await fixture(
      held: ["alice"], listed: ["alice"], at: client)
    let (modern, modernSuccessor, modernSuccession) = try await fixture(
      held: ["bob"], listed: ["bob"], at: client, predecessor: .mlDSA65)
    backend.advance(by: 3_600)
    await problem(.successionClosed) {
      try await client.transfer(successor.profile, succession: succession, via: .name("alice"))
    }
    #expect(try await client.profile(at: "alice") == legacy.profile.encoding)
    // A legacy profile no longer publishes; an ML-DSA-65 predecessor still transfers.
    let next = try await legacy.updating(legacy.profile.fields)
    await problem(.legacyAlgorithm) { try await client.publish(next) }
    try await client.transfer(modernSuccessor.profile, succession: modernSuccession,
      via: .name("bob"))
    #expect(try await client.profile(at: "bob") == modernSuccessor.profile.encoding)
    _ = modern
  }

  @Test func theBodyRoundTripsAndKeepsUnknownFields() async throws {
    let (_, client) = host()
    let (_, successor, succession) = try await fixture(
      held: ["alice"], listed: ["alice"], at: client)
    let body = try HostingSuccession(succession: succession, profile: successor.profile)
    try await body.verify(using: backend)
    let extended = try body.encoding.replacingField(4, .text("future"))
    #expect(try HostingSuccession(encoding: extended).encoding == extended)
    #expect(throws: DiemError.invalidEncoding) {
      try HostingSuccession(encoding: body.encoding.replacingField(0, .text("Diem/device")))
    }
    #expect(throws: DiemError.invalidEncoding) {
      try HostingSuccession(encoding: body.encoding.replacingField(3, nil))
    }
  }

  @Test func policyAndProblemsCarryTheNewCodes() throws {
    var policy = FakeProfileHost.policy()
    #expect(try HostingPolicy(json: FakeProfileHost.json(policy).body, domain: domain).succession == false)
    policy["succession"] = true
    #expect(try HostingPolicy(json: FakeProfileHost.json(policy).body, domain: domain).succession)
    policy["succession"] = 1
    #expect(throws: ProfileHostingError.invalidResponse) {
      try HostingPolicy(json: FakeProfileHost.json(policy).body, domain: domain)
    }
    for (code, raw) in [(HostingProblem.Code.invalidSuccession, "invalid-succession"),
      (.successionClosed, "succession-closed"), (.identitySucceeded, "identity-succeeded"),
      (.legacyAlgorithm, "legacy-algorithm")]
    {
      #expect(code.rawValue == raw && HostingProblem.Code(raw) == code)
    }
  }
}

extension [UInt8] {
  /// This canonical map with integer `key` set to `value`, or removed for nil.
  func replacingField(_ key: UInt64, _ value: CBOR?) throws -> [UInt8] {
    var map = try CBOR(decoding: self).mapValue()
    map[.unsigned(key)] = value
    return CBOR.map(map).encoded
  }
}
