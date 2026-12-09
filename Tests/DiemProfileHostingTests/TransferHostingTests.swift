#if ProfileHostingServer
import Diem
import DiemTesting
import DiemProfileHostingClient
import DiemSwiftCrypto
import HTTPTypes
import Hummingbird
import HummingbirdTesting
import NIOCore
import Testing

@testable import DiemProfileHosting

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// Name transfers on identity succession against the real host, through the client.
@Suite struct TransferHostingTests {
  static let successionPath = "/.well-known/diem/hosting/succession"
  let domain = try! DomainName("id.example")

  /// The client's HTTP over Hummingbird's test client, addressing hosts by a test header.
  struct RouterHTTP: HostingHTTPClient {
    let client: any TestClientProtocol

    func send(_ request: HostingHTTPRequest) async throws -> HostingHTTPResponse {
      guard let url = URL(string: request.url), let host = url.host else { throw ProfileHostingError.invalidResponse }
      var headers: HTTPFields = [HTTPField.Name("x-test-authority")!: host]
      for (name, value) in request.headers { headers[HTTPField.Name(name)!] = value }
      let response = try await client.execute(uri: url.path,
        method: .init(rawValue: request.method.rawValue)!, headers: headers,
        body: request.body.map { ByteBuffer(bytes: $0) })
      var fields: [String: String] = [:]
      for field in response.headers { fields[field.name.canonicalName] = field.value }
      return .init(status: Int(response.status.code), headers: fields,
        body: Array(response.body.readableBytesView))
    }
  }

  struct Harness {
    let host: DiemProfileHosting
    let client: ProfileHostingClient<RouterHTTP>
    let raw: any TestClientProtocol
    let clock: TestBackend
  }

  func withHost(bits: Int = 4, updates: Int = 12, at time: UInt64 = LegacyCutoff.time - 3_600,
    _ body: @Sendable (Harness) async throws -> Void
  ) async throws {
    let clock = TestBackend(now: time)
    let host = try await DiemProfileHosting(configuration: .init(domain: "id.example",
      maxUpdatesPerIdentityPerHour: updates,
      proofOfWork: .init(baseBits: bits, bitsPerShorterCharacter: 0)),
      databasePath: ":memory:", now: { clock.now })
    let router = Router()
    router.middlewares.add(TestAuthorityMiddleware())
    router.middlewares.add(host.middleware())
    let domain = domain
    do {
      try await Application(router: router).test(.router) { raw in
        try await body(Harness(host: host,
          client: ProfileHostingClient(domain: domain, http: RouterHTTP(client: raw)), raw: raw, clock: clock))
      }
    } catch {
      await host.shutdown()
      throw error
    }
    await host.shutdown()
  }

  func identity(_ labels: [String], _ algorithm: PublicKey.Algorithm = .ed25519,
    identityKey: IdentityPrivateKey? = nil, clock: TestBackend
  ) async throws -> TestIdentity {
    let fields = ProfileFields(domains: try labels.map { try DomainName($0 + ".id.example") })
    let legacy = algorithm.isLegacy
    let key: IdentityPrivateKey
    if let identityKey { key = identityKey }
    else if legacy { key = try await .restored(algorithm, using: clock) }
    else { key = try await .generate(algorithm, using: clock) }
    let device: DevicePrivateKey = legacy
      ? try await .restored(algorithm, using: clock) : try await .generate(algorithm, using: clock)
    return try await TestIdentity(fields, identityKey: key, deviceKey: device,
      profileLifetime: 604_800, using: clock)
  }

  /// A published predecessor holding `held`, and its ML-DSA-65 successor listing `listed`.
  func fixture(held: [String], listed: [String], _ h: Harness,
    predecessor algorithm: PublicKey.Algorithm = .ed25519
  ) async throws -> (TestIdentity, TestIdentity, IdentitySuccession) {
    let predecessor = try await identity(held, algorithm, clock: h.clock)
    try await h.client.publish(predecessor.profile, solver: PortableProofOfWorkSolver())
    let key = try await IdentityPrivateKey.generate(using: h.clock)
    let succession = try await IdentitySuccession(from: predecessor.identityKey!, to: key)
    return (predecessor, try await identity(listed, .mlDSA65, identityKey: key, clock: h.clock), succession)
  }

  func problem(_ code: HostingProblem.Code, _ body: () async throws -> Void) async {
    do {
      try await body()
      Issue.record("expected \(code.rawValue)")
    } catch let ProfileHostingError.problem(problem) {
      #expect(problem.code == code)
    } catch { Issue.record("unexpected \(error)") }
  }

  func putTransfer(_ h: Harness, _ bytes: [UInt8], host: String = "alice.id.example",
    method: HTTPRequest.Method = .put
  ) async throws -> TestResponse {
    try await h.raw.execute(uri: Self.successionPath, method: method,
      headers: [HTTPField.Name("x-test-authority")!: host], body: ByteBuffer(bytes: bytes))
  }

  @Test func transferMovesEveryNameWithoutProof() async throws {
    try await withHost { h in
      #expect(try await h.client.policy().succession)
      let (predecessor, successor, succession) = try await fixture(
        held: ["alice", "bob"], listed: ["alice", "bob"], h)
      try await h.client.transfer(successor.profile, succession: succession, via: .name("bob"))
      // The predecessor's old names now serve the successor's profile.
      #expect(try await h.client.profile(at: "alice") == successor.profile.encoding)
      #expect(try await h.client.profile(at: "bob") == successor.profile.encoding)
      let rows = try await h.host.database.snapshot()
      #expect(rows.filter { $0.hasPrefix("hosting_successions") } == [
        "hosting_successions: " + Data(predecessor.id.bytes).base64EncodedString() + " "
          + Data(successor.id.bytes).base64EncodedString() + " " + String(h.clock.now)])
      #expect(!rows.contains { $0.contains(Data(predecessor.id.bytes).base64EncodedString())
        && !$0.hasPrefix("hosting_successions") })
    }
  }

  @Test func unlistedNamesAreReleased() async throws {
    try await withHost { h in
      let (_, successor, succession) = try await fixture(held: ["alice", "bob"], listed: ["alice"], h)
      try await h.client.transfer(successor.profile, succession: succession, via: .name("bob"))
      #expect(try await h.client.profile(at: "alice") == successor.profile.encoding)
      #expect(try await h.client.profile(at: "bob") == nil)
      #expect(try await h.client.name("bob").status == .available)
    }
  }

  @Test func aFreeExtraNameNeedsAProof() async throws {
    try await withHost { h in
      let (_, successor, succession) = try await fixture(held: ["alice"], listed: ["alice", "carol"], h)
      await problem(.proofRequired) {
        try await h.client.transfer(successor.profile, succession: succession, via: .name("alice"))
      }
      try await h.client.transfer(successor.profile, succession: succession, via: .name("alice"),
        solver: PortableProofOfWorkSolver())
      #expect(try await h.client.profile(at: "carol") == successor.profile.encoding)
    }
  }

  @Test func aThirdIdentitysNameIsTakenAndChangesNothing() async throws {
    try await withHost { h in
      let other = try await identity(["dave"], clock: h.clock)
      try await h.client.publish(other.profile, solver: PortableProofOfWorkSolver())
      let (predecessor, successor, succession) = try await fixture(
        held: ["alice"], listed: ["alice", "dave"], h)
      let before = try await h.host.database.snapshot()
      await problem(.nameTaken) {
        try await h.client.transfer(successor.profile, succession: succession, via: .name("alice"),
          solver: PortableProofOfWorkSolver())
      }
      #expect(try await h.host.database.snapshot() == before)
      #expect(try await h.client.profile(at: "alice") == predecessor.profile.encoding)
      #expect(try await h.client.profile(at: "dave") == other.profile.encoding)
    }
  }

  @Test func aTransferThatFailsBeforeCommitChangesNothing() async throws {
    struct Crash: Error {}
    try await withHost { h in
      let (_, successor, succession) = try await fixture(held: ["alice", "bob"], listed: ["alice"], h)
      let before = try await h.host.database.snapshot()
      await h.host.database.failTransfersBeforeCommit { throw Crash() }
      await problem(.busy) {
        try await h.client.transfer(successor.profile, succession: succession, via: .name("alice"))
      }
      #expect(try await h.host.database.snapshot() == before)
      await h.host.database.failTransfersBeforeCommit(nil)
      try await h.client.transfer(successor.profile, succession: succession, via: .name("alice"))
      #expect(try await h.client.profile(at: "bob") == nil)
    }
  }

  @Test func aRecordedPredecessorIsFinal() async throws {
    try await withHost { h in
      let (predecessor, successor, succession) = try await fixture(held: ["alice"], listed: ["alice"], h)
      try await h.client.transfer(successor.profile, succession: succession, via: .name("alice"))
      let next = try await predecessor.updating(ProfileFields(domains: [try DomainName("erin.id.example")]))
      await problem(.identitySucceeded) {
        try await h.client.publish(next, solver: PortableProofOfWorkSolver())
      }
      let other = try await IdentityPrivateKey.generate(using: h.clock)
      let second = try await IdentitySuccession(from: predecessor.identityKey!, to: other)
      let rival = try await identity(["alice"], .mlDSA65, identityKey: other, clock: h.clock)
      await problem(.identitySucceeded) {
        try await h.client.transfer(rival.profile, succession: second, via: .name("alice"))
      }
      #expect(try await h.client.profile(at: "alice") == successor.profile.encoding)
      // The successor publishes as usual.
      try await h.client.publish(try await successor.updating(successor.profile.fields))
    }
  }

  @Test func aSuccessionChainSharesTheHourlyUpdateLimit() async throws {
    try await withHost(updates: 2) { h in
      let (_, second, first) = try await fixture(held: ["alice"], listed: ["alice"], h)
      try await h.client.transfer(second.profile, succession: first, via: .name("alice"))
      // The predecessor's publication moved with its names: the successor has used both.
      let key = try await IdentityPrivateKey.generate(using: h.clock)
      let next = try await IdentitySuccession(from: second.identityKey!, to: key)
      let third = try await identity(["alice"], .mlDSA65, identityKey: key, clock: h.clock)
      let before = try await h.host.database.snapshot()
      await problem(.rateLimited) {
        try await h.client.transfer(third.profile, succession: next, via: .name("alice"))
      }
      #expect(try await h.host.database.snapshot() == before)
      // An hour later the chain may continue.
      h.clock.advance(by: 3_601)
      try await h.client.transfer(third.profile, succession: next, via: .name("alice"))
      #expect(try await h.client.profile(at: "alice") == third.profile.encoding)
    }
  }

  @Test func theExpiryPurgeKeepsSuccessions() async throws {
    try await withHost { h in
      let (predecessor, successor, succession) = try await fixture(held: ["alice"], listed: ["alice"], h)
      try await h.client.transfer(successor.profile, succession: succession, via: .name("alice"))
      // Past the successor's expiry and grace, a publication sweeps it away.
      h.clock.advance(by: 604_800 + 2_592_000 + 1)
      let late = try await identity(["zoe"], .mlDSA65, clock: h.clock)
      try await h.client.publish(late.profile, solver: PortableProofOfWorkSolver())
      let swept = try await h.host.database.snapshot()
      #expect(swept.contains { $0.hasPrefix("hosting_successions") })
      #expect(!swept.contains { $0.hasPrefix("hosting_profiles: " + Data(successor.id.bytes).base64EncodedString()) })
      let fresh = try await TestIdentity(profile: predecessor.profile, deviceKey: predecessor.deviceKey,
        identityKey: predecessor.identityKey, profileLifetime: 604_800, using: h.clock)
        .updating(ProfileFields(domains: [try DomainName("alice.id.example")]))
      // Past the cutoff too, finality answers before the legacy refusal.
      await problem(.identitySucceeded) {
        try await h.client.publish(fresh, solver: PortableProofOfWorkSolver())
      }
    }
  }

  @Test func anIdenticalRetryReturnsTheReceipt() async throws {
    try await withHost { h in
      let (_, successor, succession) = try await fixture(held: ["alice"], listed: ["alice"], h)
      try await h.client.transfer(successor.profile, succession: succession, via: .name("alice"))
      let after = try await h.host.database.snapshot()
      try await h.client.transfer(successor.profile, succession: succession, via: .name("alice"))
      #expect(try await h.host.database.snapshot() == after)
      #expect(try await h.client.profile(at: "alice") == successor.profile.encoding)
    }
  }

  @Test func theHostRefusesInvalidSuccessions() async throws {
    try await withHost { h in
      let (_, successor, succession) = try await fixture(held: ["alice"], listed: ["alice"], h)
      // A name the predecessor does not hold.
      await problem(.invalidSuccession) {
        try await h.client.transfer(successor.profile, succession: succession, via: .name("zed"),
          solver: PortableProofOfWorkSolver())
      }
      // A predecessor with no profile here.
      let stranger = try await identity(["alice"], clock: h.clock)
      let key = try await IdentityPrivateKey.generate(using: h.clock)
      let orphan = try await IdentitySuccession(from: stranger.identityKey!, to: key)
      let orphanProfile = try await identity(["alice"], .mlDSA65, identityKey: key, clock: h.clock)
      await problem(.invalidSuccession) {
        try await h.client.transfer(orphanProfile.profile, succession: orphan, via: .name("alice"))
      }
      // A forged predecessor signature.
      var envelope = try CBOR(decoding: succession.encoding).mapValue()
      var forged = succession.predecessorSignature
      forged[0] ^= 1
      envelope[.unsigned(1)] = .bytes(forged)
      let bad = try IdentitySuccession(encoding: CBOR.map(envelope).encoded)
      await problem(.invalidSuccession) {
        try await h.client.transfer(successor.profile, succession: bad, via: .name("alice"))
      }
      // An undecodable body.
      let garbage = try await putTransfer(h, [0xa0])
      #expect(garbage.status.code == 422)
      #expect(try HostingProblem(response: .init(status: 422, body: Array(garbage.body.readableBytesView)))
        .code == .invalidSuccession)
      #expect(try await h.client.profile(at: "alice") != successor.profile.encoding)
    }
  }

  @Test func routing() async throws {
    try await withHost { h in
      let options = try await putTransfer(h, [], method: .options)
      #expect(options.status == .noContent)
      #expect(options.headers[.accessControlAllowMethods] == "PUT")
      #expect(options.headers[.accessControlAllowOrigin] == "*")
      #expect(try await putTransfer(h, [], method: .get).status == .notFound)
      #expect(try await putTransfer(h, [0xa0], host: "id.example").status == .notFound)
      #expect(try await putTransfer(h, [0xa0], host: "a.b.id.example").status == .notFound)
      let large = try await putTransfer(h, Array(repeating: 0, count: CBOR.maximumBytes + 1))
      #expect(large.status.code == 413)
    }
  }

  @Test func theCutoffClosesLegacyPredecessors() async throws {
    try await withHost { h in
      let (legacy, successor, succession) = try await fixture(held: ["alice"], listed: ["alice"], h)
      let (_, modernSuccessor, modernSuccession) = try await fixture(
        held: ["bob"], listed: ["bob"], h, predecessor: .mlDSA65)
      h.clock.advance(by: 3_600)
      await problem(.successionClosed) {
        try await h.client.transfer(successor.profile, succession: succession, via: .name("alice"))
      }
      #expect(try await h.client.profile(at: "alice") == legacy.profile.encoding)
      try await h.client.transfer(modernSuccessor.profile, succession: modernSuccession, via: .name("bob"))
      #expect(try await h.client.profile(at: "bob") == modernSuccessor.profile.encoding)
    }
  }

  @Test func legacyPublicationsCloseAtTheCutoff() async throws {
    try await withHost(at: LegacyCutoff.time - 2) { h in
      let legacy = try await identity(["alice"], clock: h.clock)
      try await h.client.publish(legacy.profile, solver: PortableProofOfWorkSolver())
      h.clock.advance(by: 1)
      let second = try await legacy.updating(legacy.profile.fields)
      try await h.client.publish(second)
      h.clock.advance(by: 1)
      #expect(LegacyCutoff.isClosed(at: h.clock.now))
      let third = try await legacy.updating(legacy.profile.fields)
      await problem(.legacyAlgorithm) { try await h.client.publish(third) }
      // The stored legacy profile is still served.
      #expect(try await h.client.profile(at: "alice") == second.encoding)
      let modern = try await identity(["bob"], .mlDSA65, clock: h.clock)
      try await h.client.publish(modern.profile, solver: PortableProofOfWorkSolver())
    }
  }
}
#endif
