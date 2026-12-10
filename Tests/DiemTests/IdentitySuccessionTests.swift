@testable import Diem
import DiemTesting
import Testing

@Suite struct IdentitySuccessionTests {
  let backend = TestBackend()

  @Test func roundTripsAndVerifies() async throws {
    for algorithm: PublicKey.Algorithm in [.ed25519, .p256, .p384] {
      let old = try await IdentityPrivateKey.restored(algorithm, using: backend)
      let new = try await IdentityPrivateKey.generate(using: backend)
      let succession = try await IdentitySuccession(from: old, to: new)
      #expect(succession.predecessor == old.publicKey)
      #expect(succession.successor == new.publicKey)
      #expect(succession.encoding.count <= IdentitySuccession.maximumBytes)
      try await succession.verify(using: backend)
      let decoded = try await IdentitySuccession(verifying: succession.encoding, using: backend)
      #expect(decoded == succession)
      #expect(decoded.encoding == succession.encoding)
      #expect(decoded.checksum == succession.checksum)
    }
  }

  @Test func replacesAnML_DSAKeyWithAnML_DSAKey() async throws {
    let old = try await IdentityPrivateKey.generate(using: backend)
    let new = try await IdentityPrivateKey.generate(using: backend)
    #expect(old.publicKey.key.algorithm == .mlDSA87)
    let succession = try await IdentitySuccession(from: old, to: new)
    // Two ML-DSA-87 keys (2,592 bytes each) and signatures (4,627 each) take 14,531 bytes,
    // which leaves 1,853 bytes of the limit for extension fields.
    #expect(succession.encoding.count == 14_531)
    #expect(succession.encoding.count <= IdentitySuccession.maximumBytes)
    try await succession.verify(using: backend)
    let decoded = try await IdentitySuccession(verifying: succession.encoding, using: backend)
    #expect(decoded == succession)
    #expect(decoded.encoding == succession.encoding)
  }

  /// No ML-DSA-65 identity was issued, but the algorithm stays valid: a restored one still
  /// signs a succession to ML-DSA-87 that verifies.
  @Test func replacesAnML_DSA65KeyWithAnML_DSA87Key() async throws {
    let old = try await IdentityPrivateKey.restored(.mlDSA65, using: backend)
    let new = try await IdentityPrivateKey.generate(using: backend)
    let succession = try await IdentitySuccession(from: old, to: new)
    #expect(succession.encoding.count == 12_573)
    let decoded = try await IdentitySuccession(verifying: succession.encoding, using: backend)
    #expect(decoded.predecessor.key.algorithm == .mlDSA65 && decoded.successor.key.algorithm == .mlDSA87)
  }

  @Test func keepsUnknownFields() async throws {
    let succession = try await IdentitySuccession(
      from: .restored(.ed25519, using: backend), to: .generate(using: backend))
    let extended = try succession.encoding.replacing(3, .text("future"))
      .replacing(application: .test, .unsigned(1))
    let decoded = try await IdentitySuccession(verifying: extended, using: backend)
    #expect(decoded.encoding == extended)
    #expect(decoded.checksum == succession.checksum)
    // Statement fields are signed: kept, but they change what both keys signed.
    let statement = try succession.statement.replacing(4, .unsigned(1))
    let altered = try succession.encoding.replacing(0, .bytes(statement))
    #expect(try IdentitySuccession(encoding: altered).encoding == altered)
    await #expect(throws: DiemError.invalidSignature) {
      try await IdentitySuccession(verifying: altered, using: backend)
    }
  }

  @Test func refusesAlteredSignatures() async throws {
    let succession = try await IdentitySuccession(
      from: .restored(.ed25519, using: backend), to: .generate(using: backend))
    for key in [IdentitySuccession.cborKeyPredecessorSignature, IdentitySuccession.cborKeySuccessorSignature] {
      var signature = key == 1 ? succession.predecessorSignature : succession.successorSignature
      signature[0] ^= 1
      let altered = try succession.encoding.replacing(key, .bytes(signature))
      await #expect(throws: DiemError.invalidSignature) {
        try await IdentitySuccession(verifying: altered, using: backend)
      }
    }
    let swapped = try succession.encoding
      .replacing(1, .bytes(succession.successorSignature))
      .replacing(2, .bytes(succession.predecessorSignature))
    await #expect(throws: DiemError.invalidSignature) {
      try await IdentitySuccession(verifying: swapped, using: backend)
    }
    // Two ML-DSA-87 successors: the predecessor's signature verifies only for its own key.
    let other = try await IdentityPrivateKey.generate(using: backend)
    let replaced = try succession.statement.replacing(3, .bytes(other.publicKey.key.encoding))
    await #expect(throws: DiemError.invalidSignature) {
      try await IdentitySuccession(verifying: succession.encoding.replacing(0, .bytes(replaced)), using: backend)
    }
  }

  @Test func refusesTheSameKeyAndALegacySuccessor() async throws {
    let key = try await IdentityPrivateKey.restored(.ed25519, using: backend)
    let new = try await IdentityPrivateKey.generate(using: backend)
    await #expect(throws: DiemError.identityMismatch) { try await IdentitySuccession(from: new, to: new) }
    for algorithm: PublicKey.Algorithm in [.ed25519, .p256] {
      let legacy = try await IdentityPrivateKey.restored(algorithm, using: backend)
      await #expect(throws: DiemError.unsupportedAlgorithm) {
        try await IdentitySuccession(from: key, to: legacy)
      }
    }
    // The same checks on a decoded record that both keys did sign.
    let valid = try await IdentitySuccession(from: key, to: new)
    func signed(_ predecessor: IdentityPrivateKey, _ successor: IdentityPrivateKey) async throws -> [UInt8] {
      let statement = try valid.statement
        .replacing(2, .bytes(predecessor.publicKey.key.encoding))
        .replacing(3, .bytes(successor.publicKey.key.encoding))
      return CBOR.record([
        0: .bytes(statement),
        1: .bytes(try await predecessor.key.signature(for: statement)),
        2: .bytes(try await successor.key.signature(for: statement)),
      ]).encoded
    }
    let hardware = try await IdentityPrivateKey.restored(.p384, using: backend)
    await #expect(throws: DiemError.identityMismatch) {
      try await IdentitySuccession(verifying: signed(hardware, hardware), using: backend)
    }
    let legacy = try await IdentityPrivateKey.restored(.ed25519, using: backend)
    let legacySuccession = try await signed(key, legacy)
    _ = try IdentitySuccession(encoding: legacySuccession)
    await #expect(throws: DiemError.unsupportedAlgorithm) {
      try await IdentitySuccession(verifying: legacySuccession, using: backend)
    }
  }

  @Test func seedSuccession() async throws {
    let seed = try IdentitySeed.generate(using: backend)
    let old = try await seed.identityKey(.ed25519, using: backend)
    let (succession, successor) = try await seed.succession(of: old.publicKey, using: backend)
    let derived = try await seed.identityKey(.mlDSA87, using: backend)
    #expect(successor.publicKey == derived.publicKey)
    #expect(succession.predecessor == old.publicKey)
    #expect(succession.successor == successor.publicKey)
    try await succession.verify(using: backend)
    // An Ed25519 key and signature with an ML-DSA-87 key and signature.
    #expect(succession.encoding.count == 7_405)

    let other = try await IdentitySeed.generate(using: backend).identityKey(.ed25519, using: backend)
    await #expect(throws: DiemError.identityMismatch) {
      try await seed.succession(of: other.publicKey, using: backend)
    }
    await #expect(throws: DiemError.identityMismatch) {
      try await seed.succession(of: successor.publicKey, using: backend)
    }
  }

  @Test func refusesOversizeAndOtherRecords() async throws {
    let succession = try await IdentitySuccession(
      from: .restored(.ed25519, using: backend), to: .generate(using: backend))
    let padding = [UInt8](repeating: 0, count: IdentitySuccession.maximumBytes - succession.encoding.count)
    let oversize = try succession.encoding.replacing(application: .test, .bytes(padding))
    #expect(oversize.count > IdentitySuccession.maximumBytes)
    #expect(throws: DiemError.invalidEncoding) { try IdentitySuccession(encoding: oversize) }

    // A device certificate is not a succession, and a succession is not a certificate.
    let identity = try await TestIdentity(
      .data([1]), identityKey: .generate(using: backend), deviceKey: .generate(using: backend),
      using: backend)
    let certificate = identity.profile.devices[0]
    #expect(throws: DiemError.invalidEncoding) { try IdentitySuccession(encoding: certificate.encoding) }
    let disguised = try certificate.encoding.replacing(2, .bytes(certificate.signedMessage.signature))
    #expect(throws: DiemError.invalidEncoding) { try IdentitySuccession(encoding: disguised) }
    #expect(throws: DiemError.invalidEncoding) { try DeviceCertificate(encoding: succession.encoding) }
    // A device key is not an identity key.
    let device = try await DevicePrivateKey.generate(using: backend)
    let statement = try succession.statement.replacing(3, .bytes(device.publicKey.key.encoding))
    #expect(throws: DiemError.invalidEncoding) {
      try IdentitySuccession(encoding: succession.encoding.replacing(0, .bytes(statement)))
    }
    #expect(throws: DiemError.invalidEncoding) {
      try IdentitySuccession(encoding: succession.encoding.replacing(0, .bytes(try statement.replacing(1, .unsigned(2)))))
    }
  }
}
