import Diem
import DiemTesting
import Testing
@testable import DiemProfileHostingClient

@Suite struct RefusalTests {
  let domain = try! DomainName("id.example")

  func identity() async throws -> TestIdentity {
    let backend = TestBackend()
    return try await TestIdentity(ProfileFields(domains: [DomainName("alice.id.example")]),
      identityKey: .restored(.ed25519, using: backend),
      deviceKey: .restored(.ed25519, using: backend), using: backend)
  }

  @Test func invalidRefusalsDoNoWork() async throws {
    let identity = try await identity()
    for labels in [
      [["label": "elsewhere", "reason": "proof-required", "requiredBits": 4]],
      [["label": "alice", "reason": "other", "requiredBits": 4]],
      [["label": "alice", "reason": "proof-required", "requiredBits": 4],
        ["label": "alice", "reason": "proof-required", "requiredBits": 4]],
    ] {
      let response = FakeProfileHost.json(["type": "urn:diem:profile-hosting:proof-required",
        "title": "proof-required", "status": 403, "detail": "Proof", "labels": labels], status: 403)
      let http = StubHTTP(response)
      let host = ProfileHostingClient(domain: domain, http: http)
      let solver = RecordingSolver()
      await #expect(throws: ProfileHostingError.invalidResponse) {
        try await host.publish(identity.profile, solver: solver)
      }
      #expect(await solver.puzzles.isEmpty)
      #expect(await http.requests.count == 1)
    }
    for bits in [-1, Int64(ProofOfWorkPuzzle.defaultMaximumRequiredBits + 1), 40, 64, 65, Int64.max] {
      let response = FakeProfileHost.json(["type": "urn:diem:profile-hosting:proof-required",
        "title": "proof-required", "status": 403, "detail": "Proof",
        "labels": [["label": "alice", "reason": "proof-required", "requiredBits": bits]]],
        status: 403)
      let host = ProfileHostingClient(domain: domain, http: StubHTTP(response))
      let solver = RecordingSolver()
      await #expect(throws: ProfileHostingError.unsolvable("alice")) {
        try await host.publish(identity.profile, solver: solver)
      }
      #expect(await solver.puzzles.isEmpty)
    }
  }

  @Test func clientAndSolverEnforceConfigurableDifficultyCap() async throws {
    let identity = try await identity()
    let capped = ProfileHostingClient(domain: domain, http: StubHTTP(FakeProfileHost.json([
      "type": "urn:diem:profile-hosting:proof-required", "title": "proof-required",
      "status": 403, "detail": "Proof",
      "labels": [["label": "alice", "reason": "proof-required", "requiredBits": 12]],
    ], status: 403)), maximumRequiredBits: 11)
    let solver = RecordingSolver()
    await #expect(throws: ProfileHostingError.unsolvable("alice")) {
      try await capped.publish(identity.profile, solver: solver)
    }
    #expect(await solver.puzzles.isEmpty)

    // Policy fallback difficulty exceeding maximumRequiredBits also fails fast before solving.
    actor SequenceHTTP: HostingHTTPClient {
      var responses: [HostingHTTPResponse]
      init(_ responses: [HostingHTTPResponse]) { self.responses = responses }
      func send(_ request: HostingHTTPRequest) -> HostingHTTPResponse { responses.removeFirst() }
    }
    let fallbackHTTP = SequenceHTTP([
      FakeProfileHost.json([
        "type": "urn:diem:profile-hosting:proof-required", "title": "proof-required",
        "status": 403, "detail": "Proof",
        "labels": [["label": "alice", "reason": "proof-required"]],
      ], status: 403),
      FakeProfileHost.json([
        "domain": "id.example", "labelPattern": "[a-z0-9-]+", "maxClaimsPerIdentity": 3,
        "maxUpdatesPerIdentityPerHour": 12, "claimGraceAfterExpiry": 2_592_000,
        "proofOfWork": [
          "algorithm": "sha256-leading-zero-bits-v1", "baseBits": 30,
          "bitsPerShorterCharacter": 0, "referenceLength": 8,
        ],
      ]),
    ])
    let fallbackHost = ProfileHostingClient(domain: domain, http: fallbackHTTP)
    await #expect(throws: ProfileHostingError.unsolvable("alice")) {
      try await fallbackHost.publish(identity.profile, solver: solver)
    }
    #expect(await solver.puzzles.isEmpty)

    // prove(_:identity:solver:) fails fast when any planned name exceeds maximumRequiredBits.
    let plan = HostingPlan(domain: domain, identityID: identity.id, names: [
      .init(label: "alice", status: .needsProof(requiredBits: 4)),
      .init(label: "bob", status: .needsProof(requiredBits: Int64(ProofOfWorkPuzzle.defaultMaximumRequiredBits + 1))),
    ])
    await #expect(throws: ProfileHostingError.unsolvable("bob")) {
      try await ProfileHostingClient(domain: domain, http: FakeProfileHost())
        .prove(plan, identity: identity.id, solver: solver)
    }
    #expect(await solver.puzzles.isEmpty)

    // PortableProofOfWorkSolver enforces its own configurable cap.
    let hardPuzzle = try ProofOfWorkPuzzle(domain: domain, label: "alice",
      identityID: identity.id, requiredBits: ProofOfWorkPuzzle.defaultMaximumRequiredBits + 1)
    await #expect(throws: ProfileHostingError.unsolvable("alice")) {
      try await PortableProofOfWorkSolver().solve(hardPuzzle)
    }
    let smallPuzzle = try ProofOfWorkPuzzle(domain: domain, label: "alice",
      identityID: identity.id, requiredBits: 4)
    await #expect(throws: ProfileHostingError.unsolvable("alice")) {
      try await PortableProofOfWorkSolver(maximumRequiredBits: 3).solve(smallPuzzle)
    }
    let solved = try await PortableProofOfWorkSolver(maximumRequiredBits: 4).solve(smallPuzzle)
    #expect(smallPuzzle.isSolved(by: solved))
  }

  @Test func plansAreBoundToDomainAndIdentity() async throws {
    let host = ProfileHostingClient(domain: domain, http: FakeProfileHost())
    let identity = try await identity()
    let plan = try await host.plan(labels: ["alice"], identity: identity.id)
    let solver = RecordingSolver()
    await #expect(throws: ProfileHostingError.domainsMismatch) {
      try await host.prove(plan, identity: Digest(hashing: []), solver: solver)
    }
    let other = ProfileHostingClient(domain: try DomainName("other.example"), http: FakeProfileHost())
    await #expect(throws: ProfileHostingError.domainsMismatch) {
      try await other.prove(plan, identity: identity.id, solver: solver)
    }
    await #expect(throws: ProfileHostingError.invalidLabel("bad.name")) {
      try await host.prove(["alice", "bad.name"], identity: identity.id, solver: solver)
    }
    #expect(await solver.puzzles.isEmpty)
  }

  @Test func zeroBitsNeedNoSolver() async throws {
    let http = StubHTTP(FakeProfileHost.json(["label": "alice", "status": "available", "requiredBits": 0]))
    let host = ProfileHostingClient(domain: domain, http: http)
    let solver = RecordingSolver(bad: true)
    let identity = Digest(hashing: [])
    #expect(try await host.prove(["alice"], identity: identity, solver: solver).isEmpty)
    #expect(await solver.puzzles.isEmpty)
  }

  @Test func schemaIntegersAndResponseBounds() async throws {
    let malformed = Array(#"{"label":"alice","status":"available","requiredBits":18446744073709551616}"#.utf8)
    let host = ProfileHostingClient(domain: domain, http: StubHTTP(.init(status: 200, body: malformed)))
    await #expect(throws: ProfileHostingError.invalidResponse) { try await host.name("alice") }
    let large = ProfileHostingClient(domain: domain, http: StubHTTP(.init(status: 200,
      body: Array(repeating: 0, count: JSON.maximumBytes + 1))))
    await #expect(throws: ProfileHostingError.tooLarge) { try await large.profile(at: "alice") }
    let wrongName = ProfileHostingClient(domain: domain, http: StubHTTP(FakeProfileHost.json([
      "label": "bob", "status": "available", "requiredBits": 4])))
    await #expect(throws: ProfileHostingError.invalidResponse) { try await wrongName.name("alice") }
  }

  @Test func wrongPublishedIdentityAndEmptyHost() async throws {
    let identity = try await identity()
    let host = ProfileHostingClient(domain: domain, http: StubHTTP(FakeProfileHost.json([
      "identity": "wrong", "revision": 1, "domains": ["alice.id.example"]])))
    await #expect(throws: ProfileHostingError.publishedMismatch) {
      try await host.publish(identity.profile)
    }
    let released = try await identity.updating(ProfileFields())
    await #expect(throws: ProfileHostingError.noHostedName) { try await host.publish(released) }
  }
}
