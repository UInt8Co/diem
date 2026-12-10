@testable import Diem
import DiemTesting
import Foundation
import Testing

/// The cross-language vector files written by `diem-vectors`, other than the frozen
/// `diem-v5.json` (see `IdentityTests`) and the sealed seeds (see `IdentitySeedTests`).
@Suite struct VectorFileTests {
  let backend = TestBackend()

  static func bytes(_ hex: String) -> [UInt8] {
    stride(from: 0, to: hex.count, by: 2).map { UInt8(hex.dropFirst($0).prefix(2), radix: 16)! }
  }

  static func load<T: Decodable>(_ name: String, as type: T.Type = T.self) throws -> T {
    let url = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../Vectors/\(name)")
    return try JSONDecoder().decode(T.self, from: Data(contentsOf: url))
  }

  @Test func p384DeviceUnderAnMLDSAIdentity() async throws {
    struct Fixture: Decodable {
      struct HighS: Decodable { let contentSignature, profile, proofSignature, proof: String }
      struct Vector: Decodable {
        let identityAlgorithm, deviceAlgorithm: UInt64
        let deviceSecret, identityKey, identityID, deviceKey, deviceID: String
        let profile, proof: String
        let highS: HighS
      }
      let now: UInt64
      let application: String
      let vectors: [Vector]
    }
    let fixture = try Self.load("p384.json", as: Fixture.self)
    #expect(!fixture.vectors.isEmpty)
    for vector in fixture.vectors {
      #expect(vector.identityAlgorithm == PublicKey.Algorithm.mlDSA87.rawValue)
      #expect(vector.deviceAlgorithm == PublicKey.Algorithm.p384.rawValue)
      let profile = try ProfileRecord(encoding: Self.bytes(vector.profile))
      #expect(profile.id.bytes == Self.bytes(vector.identityID))
      #expect(profile.devices[0].device.key.encoding == Self.bytes(vector.deviceKey))
      #expect(profile.devices[0].device.key.algorithm == .p384)
      try await profile.verify(using: backend, at: fixture.now)
      let proof = try ProofRecord(encoding: Self.bytes(vector.proof))
      try await proof.verify(against: profile, using: backend, at: fixture.now)
      #expect(proof.application.name == fixture.application)
      // The device key is the one the secret restores.
      let restored = try await backend.makePrivateKey(
        .p384, for: .device, restoring: Self.bytes(vector.deviceSecret))
      #expect(restored.publicKey.encoding == Self.bytes(vector.deviceKey))

      // High-S signatures are refused under every policy, stored profile content included.
      let twin = try ProfileRecord(encoding: Self.bytes(vector.highS.profile))
      await #expect(throws: DiemError.invalidSignature) {
        try await twin.verify(using: backend, at: fixture.now)
      }
      #expect(!P384Signature.isCanonical(Self.bytes(vector.highS.contentSignature)))
      await #expect(throws: DiemError.invalidSignature) {
        try await ProofRecord(encoding: Self.bytes(vector.highS.proof))
          .verify(against: profile, using: backend, at: fixture.now)
      }
    }
  }

  @Test func identitySuccessions() async throws {
    struct Fixture: Decodable {
      struct Vector: Decodable {
        let name, predecessorKey, successorKey, statement, predecessorSignature, successorSignature, record: String
        let entropy: String?
      }
      struct Invalid: Decodable { let name, record: String }
      let maximumBytes: Int
      let vectors: [Vector]
      let invalid: [Invalid]
    }
    let fixture = try Self.load("identity-succession.json", as: Fixture.self)
    #expect(fixture.maximumBytes == IdentitySuccession.maximumBytes)
    #expect(fixture.vectors.contains { $0.name == "mlDSA87-to-mlDSA87" })
    #expect(fixture.vectors.contains { $0.name == "mlDSA65-to-mlDSA87" })
    for vector in fixture.vectors {
      let record = Self.bytes(vector.record)
      let succession = try await IdentitySuccession(verifying: record, using: backend)
      #expect(succession.encoding == record)
      #expect(succession.statement == Self.bytes(vector.statement))
      #expect(succession.predecessor.key.encoding == Self.bytes(vector.predecessorKey))
      #expect(succession.successor.key.encoding == Self.bytes(vector.successorKey))
      #expect(succession.predecessorSignature == Self.bytes(vector.predecessorSignature))
      #expect(succession.successorSignature == Self.bytes(vector.successorSignature))
      if let entropy = vector.entropy {
        let seed = try IdentitySeed(entropy: Self.bytes(entropy))
        let (derived, successor) = try await seed.succession(of: succession.predecessor, using: backend)
        #expect(successor.publicKey == succession.successor)
        try await derived.verify(using: backend)
      }
    }
    for vector in fixture.invalid {
      let record = Self.bytes(vector.record)
      await #expect(throws: DiemError.self, "\(vector.name)") {
        try await IdentitySuccession(verifying: record, using: backend)
      }
    }
  }

  /// Diem Web's `seeds.succession`, made in a browser (Ed25519 by WebCrypto, ML-DSA-87 hedged
  /// by @noble/post-quantum), verifies natively and states what the seed's native succession
  /// states; with a deterministic Ed25519 the signatures match too.
  @Test func webIdentitySuccessionVerifies() async throws {
    struct Fixture: Decodable { let entropy, predecessorKey, record: String }
    let fixture = try Self.load("web-identity-succession.json", as: Fixture.self)
    let record = Self.bytes(fixture.record)
    let succession = try await IdentitySuccession(verifying: record, using: backend)
    #expect(succession.encoding == record)
    #expect(succession.predecessor.key.encoding == Self.bytes(fixture.predecessorKey))
    let seed = try IdentitySeed(entropy: Self.bytes(fixture.entropy))
    let (native, _) = try await seed.succession(of: succession.predecessor, using: backend)
    #expect(native.statement == succession.statement)
    _ = try await IdentitySuccession(verifying: native.encoding, using: backend)
    // CryptoKit's Ed25519 signatures are randomized; Swift Crypto's elsewhere are deterministic.
    #if !canImport(CryptoKit)
      #expect(native.predecessorSignature == succession.predecessorSignature)
    #endif
    var altered = record
    altered[altered.count - 1] ^= 1
    await #expect(throws: DiemError.invalidSignature) {
      try await IdentitySuccession(verifying: altered, using: backend)
    }
  }
}
