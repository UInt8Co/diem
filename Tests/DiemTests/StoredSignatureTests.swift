@testable import Diem
import DiemTesting
import Testing

/// Records stored before Diem enforced low-S P-256 signatures keep verifying exactly as
/// stored; fresh signatures stay strict.
@Suite struct StoredSignatureTests {
  let backend = TestBackend()

  /// `signed` with its high-S twin `(r, n - s)`, as P-256 signers produced before Diem
  /// enforced low-S.
  func highS(_ signed: SignedMessage) throws -> SignedMessage {
    SignedMessage(message: signed.message, signature: try P256Signature.negateS(signed.signature))
  }

  /// `profile`'s exact encoding with every certificate and the content signed high-S.
  func highSProfile(_ profile: ProfileRecord) throws -> [UInt8] {
    CBOR.record([
      ProfileRecord.cborKeyTag: .text("Diem/profile"), ProfileRecord.cborKeyVersion: .unsigned(5),
      ProfileRecord.cborKeyIdentityKey: .bytes(profile.identityKey.key.encoding),
      ProfileRecord.cborKeyDevices: .array(
        try profile.devices.map { .bytes(try highS($0.signedMessage).encoding) }),
      ProfileRecord.cborKeyContent: .bytes(try highS(profile.signedContent).encoding),
    ]).encoded
  }

  /// A P-256 identity with a P-256 device, like a WebCrypto or Secure Enclave signer.
  func p256Identity() async throws -> TestIdentity {
    try await TestIdentity(.data([1]),
      identityKey: IdentityPrivateKey(backend.makePrivateKey(.p256, for: .identity)),
      deviceKey: .generate(.p256, using: backend), using: backend)
  }

  @Test func signedMessagesTakeAnExplicitPolicy() async throws {
    let key = try await backend.makePrivateKey(.p256, for: .device)
    let other = try await backend.makePrivateKey(.p256, for: .device)
    let signed = try await SignedMessage(signing: Array("stored".utf8), with: key)
    let stored = try highS(signed)
    let encoding = stored.encoding

    try await stored.verify(by: key.publicKey, using: backend, policy: .stored)
    #expect(stored.encoding == encoding && !P256Signature.isCanonical(stored.signature))
    await #expect(throws: DiemError.invalidSignature) {
      try await stored.verify(by: key.publicKey, using: backend, policy: .fresh)
    }
    // A verify call that does not name a policy is strict.
    await #expect(throws: DiemError.invalidSignature) {
      try await stored.verify(by: key.publicKey, using: backend)
    }
    try await signed.verify(by: key.publicKey, using: backend, policy: .stored)

    // The stored policy still needs the right key, the exact message and 1 <= r, s < n.
    await #expect(throws: DiemError.invalidSignature) {
      try await stored.verify(by: other.publicKey, using: backend, policy: .stored)
    }
    await #expect(throws: DiemError.invalidSignature) {
      try await SignedMessage(message: Array("storee".utf8), signature: stored.signature)
        .verify(by: key.publicKey, using: backend, policy: .stored)
    }
    let order: [UInt8] = [
      0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ]
    let r = Array(signed.signature.prefix(32))
    for invalid in [r + order, r + [UInt8](repeating: 0, count: 32), order + signed.signature.suffix(32),
      Array(signed.signature.prefix(63))]
    {
      await #expect(throws: DiemError.invalidSignature) {
        try await SignedMessage(message: signed.message, signature: invalid)
          .verify(by: key.publicKey, using: backend, policy: .stored)
      }
    }

    // Other algorithms verify the same way under either policy.
    let ed25519 = try await backend.makePrivateKey(.ed25519, for: .device)
    let message = try await SignedMessage(signing: [1], with: ed25519)
    try await message.verify(by: ed25519.publicKey, using: backend, policy: .stored)
    try await message.verify(by: ed25519.publicKey, using: backend, policy: .fresh)
  }

  @Test func highSStoredProfileVerifiesAsStoredAndReopens() async throws {
    let identity = try await p256Identity()
    let bytes = try highSProfile(identity.profile)
    let stored = try await ProfileRecord(verifying: bytes, using: backend)
    try await stored.verify(using: backend)
    #expect(stored.encoding == bytes)
    #expect(!P256Signature.isCanonical(stored.signedContent.signature))
    #expect(!P256Signature.isCanonical(stored.devices[0].signedMessage.signature))
    // The twin signs the same content, but its signatures, and so its checksum, differ.
    #expect(stored.digest == identity.profile.digest && stored.checksum != identity.profile.checksum)

    // The identity reopens on its stored profile and publishes the next revision low-S,
    // keeping the stored certificate verbatim.
    var reopened = try await TestIdentity(profile: stored, deviceKey: identity.deviceKey,
      identityKey: identity.identityKey, using: backend)
    let next = try await reopened.update(.data([2]))
    try await ProfileRecord(verifying: next.encoding, using: backend).verify(using: backend)
    #expect(next.previousDigest == stored.digest && next.devices == stored.devices)
    #expect(P256Signature.isCanonical(next.signedContent.signature))

    // A tampered high-S profile still fails.
    var corrupt = bytes
    corrupt[corrupt.count - 1] ^= 1
    await #expect(throws: DiemError.invalidSignature) {
      try await ProfileRecord(verifying: corrupt, using: backend)
    }
  }

  @Test func highSProofIsRefusedEvenAgainstAStoredProfile() async throws {
    let identity = try await p256Identity()
    let stored = try ProfileRecord(encoding: highSProfile(identity.profile))
    let proof = try await identity.prove(.bytes([7]), for: .test)
    try await proof.verify(against: stored, using: backend)

    let malleated = try ProofRecord(highS(proof.signedMessage))
    await #expect(throws: DiemError.invalidSignature) {
      try await malleated.verify(against: stored, using: backend)
    }
    await #expect(throws: DiemError.invalidSignature) {
      try await ProofRecord(encoding: malleated.encoding).verify(against: identity.profile, using: backend)
    }
  }
}
