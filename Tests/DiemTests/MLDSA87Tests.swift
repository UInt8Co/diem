@testable import Diem
import DiemTesting
import Testing

/// ML-DSA-87, the identity-key algorithm, and the sizes of the records it signs. The sizes
/// are measured here and quoted in the documentation; a change to any of them fails a test.
@Suite struct MLDSA87Tests {
  let backend = TestBackend()

  @Test func keysAreCodeEightWithTheirFIPS204Lengths() async throws {
    #expect(PublicKey.Algorithm.mlDSA87.rawValue == 8 && !PublicKey.Algorithm.mlDSA87.isLegacy)
    #expect(PublicKey.Algorithm.mlDSA87.signatureLength == 4627)
    let key = try await IdentityPrivateKey.generate(using: backend)
    let publicKey = key.publicKey.key
    #expect(publicKey.algorithm == .mlDSA87 && publicKey.rawRepresentation.count == 2592)
    #expect(publicKey.encoding.count == 2613)
    #expect(try PublicKey(encoding: publicKey.encoding) == publicKey)
    #expect(try IdentityPublicKey(PublicKey(encoding: publicKey.encoding)).id == key.publicKey.id)
    // The secret is the 32-byte FIPS 204 seed, from which the key restores.
    #expect(key.rawRepresentation?.count == 32)
    let restored = try await backend.makePrivateKey(.mlDSA87, for: .identity, restoring: key.rawRepresentation)
    #expect(restored.publicKey == publicKey)
    for length in [1952, 2591, 2593] {
      #expect(throws: DiemError.invalidKey) {
        try PublicKey(purpose: .identity, algorithm: .mlDSA87, rawRepresentation: [UInt8](repeating: 1, count: length))
      }
    }
    // An ML-DSA-65 key's bytes are not an ML-DSA-87 key, nor the reverse.
    let other = try await backend.restoredKey(.mlDSA65, for: .identity).publicKey
    #expect(throws: DiemError.invalidKey) {
      try PublicKey(purpose: .identity, algorithm: .mlDSA87, rawRepresentation: other.rawRepresentation)
    }
    #expect(throws: DiemError.invalidKey) {
      try PublicKey(purpose: .identity, algorithm: .mlDSA65, rawRepresentation: publicKey.rawRepresentation)
    }
  }

  @Test func signaturesVerifyOnlyAsMLDSA87() async throws {
    let key = try await IdentityPrivateKey.generate(using: backend).key
    let signed = try await SignedMessage(signing: Array("identity".utf8), with: key)
    #expect(signed.signature.count == 4627)
    try await signed.verify(by: key.publicKey, using: backend)
    await #expect(throws: DiemError.invalidSignature) {
      try await SignedMessage(message: signed.message, signature: Array(signed.signature.dropLast()))
        .verify(by: key.publicKey, using: backend)
    }
    let mlDSA65 = try await backend.restoredKey(.mlDSA65, for: .identity)
    let short = try await SignedMessage(signing: signed.message, with: mlDSA65)
    await #expect(throws: DiemError.invalidSignature) { try await short.verify(by: key.publicKey, using: backend) }
  }

  @Test func newIdentitiesAreMLDSA87AndNewDevicesMLDSA65() async throws {
    #expect(PublicKey.Purpose.identity.defaultAlgorithm == .mlDSA87)
    #expect(PublicKey.Purpose.device.defaultAlgorithm == .mlDSA65)
    let identity = try await TestIdentity(.data([]), using: backend)
    #expect(identity.profile.identityKey.key.algorithm == .mlDSA87)
    #expect(identity.profile.signer.key.algorithm == .mlDSA65)
  }

  @Test func seedsDeriveOneKeyPerAlgorithm() async throws {
    let seed = try IdentitySeed.generate(using: backend)
    #expect(IdentitySeed.derivationInfo(for: .mlDSA87).last == 8)
    let first = try await seed.identityKey(.mlDSA87, using: backend)
    let again = try await IdentitySeed(phrase: seed.phrase).identityKey(.mlDSA87, using: backend)
    #expect(first.publicKey == again.publicKey && first.rawRepresentation == again.rawRepresentation)
    #expect(try seed.seed(for: .mlDSA87) == first.rawRepresentation)
    let mlDSA65 = try await seed.identityKey(.mlDSA65, using: backend)
    #expect(try seed.seed(for: .mlDSA87) != seed.seed(for: .mlDSA65))
    #expect(try await seed.identityKey(matching: mlDSA65.publicKey, using: backend).publicKey == mlDSA65.publicKey)
    #expect(try await seed.identityKey(matching: first.publicKey, using: backend).publicKey == first.publicKey)
  }

  /// No ML-DSA-65 identity was issued, but one still certifies devices whose profiles verify.
  @Test func mlDSA65IdentitiesStillVerify() async throws {
    let identityKey = try await IdentityPrivateKey.restored(.mlDSA65, using: backend)
    let identity = try await TestIdentity(.data([1]), identityKey: identityKey,
      deviceKey: .generate(using: backend), using: backend)
    let profile = try await ProfileRecord(verifying: identity.profile.encoding, using: backend)
    #expect(profile.identityKey.key.algorithm == .mlDSA65)
  }

  @Test func measuredSizes() async throws {
    let seed = try IdentitySeed.generate(using: backend)
    var identity = try await TestIdentity(.data([]),
      identityKey: seed.identityKey(.mlDSA87, using: backend), deviceKey: .generate(using: backend),
      using: backend)
    let certificate = identity.profile.devices[0].encoding.count
    // A 1,973-byte ML-DSA-65 device key and a 4,627-byte ML-DSA-87 signature among its fields.
    #expect(certificate == 6_678)
    // Each listed certificate also takes a 3-byte byte-string head. The rest of a first
    // revision is the identity key, the device's content signature and the content fields;
    // later revisions also carry the previous revision's digest.
    let perDevice = certificate + 3
    let base = identity.profile.encoding.count - perDevice
    #expect(base == 6_090)
    // ProfileSizeTests reaches the same count by signing.
    #expect((CBOR.maximumBytes - base) / perDevice == 38)

    // A device-link grant carries the profile and a sealed seed.
    let recipient = try await backend.makeEncryptionKey()
    let sealed = try await seed.sealed(to: recipient.publicKey, identity: identity.profile.identityKey, using: backend)
    #expect(sealed.encoding.count == 5_064)
    var granted = 0
    while true {
      do {
        _ = try DeviceLinkGrant(profile: identity.profile, domain: DomainName("example.com"), seed: sealed)
        granted = identity.profile.devices.count
      } catch DiemError.invalidDeviceLink { break }
      try await identity.add(DevicePrivateKey.generate(using: backend).publicKey)
    }
    #expect(granted == 37)
    print("ML-DSA-87 sizes: certificate \(certificate), per device \(perDevice), profile base \(base), sealed seed \(sealed.encoding.count), grant devices \(granted)")
  }
}
