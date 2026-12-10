@testable import Diem
import DiemSwiftCrypto
import DiemTesting
import Foundation
import Testing

@Suite struct CryptoPrimitiveTests {
  let backend = SwiftCryptoBackend()

  @Test func sha2MatchesFIPSVectors() {
    func hex(_ bytes: [UInt8]) -> String {
      bytes.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
    }
    #expect(hex(SHA2.sha256([])) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    #expect(hex(SHA2.sha256(Array("abc".utf8))) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    #expect(
      hex(SHA2.sha256(Array("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".utf8)))
        == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    #expect(
      hex(SHA2.sha512(Array("abc".utf8)))
        == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    #expect(
      hex(SHA2.sha512([UInt8](repeating: 0x61, count: 1_000_000))).hasPrefix("e718483d0ce76964"))
  }

  @Test(arguments: PublicKey.Algorithm.allCases)
  func signedMessagesVerifyOnlyAgainstTheirKey(algorithm: PublicKey.Algorithm) async throws {
    let key = try await backend.restoredKey(algorithm, for: .device)
    let other = try await backend.restoredKey(algorithm, for: .device)
    let signed = try await SignedMessage(signing: Array("hello".utf8), with: key)
    let decoded = try SignedMessage(encoding: signed.encoding)
    try await decoded.verify(by: key.publicKey, using: backend)
    await #expect(throws: DiemError.invalidSignature) {
      try await decoded.verify(by: other.publicKey, using: backend)
    }
    let tampered = SignedMessage(message: Array("hellp".utf8), signature: signed.signature)
    await #expect(throws: DiemError.invalidSignature) {
      try await tampered.verify(by: key.publicKey, using: backend)
    }
    #expect(decoded.digest == Digest(hashing: Array("hello".utf8)))
  }

  @Test func softwareKeysRestoreFromTheirSecret() async throws {
    for algorithm in PublicKey.Algorithm.allCases {
      let key = try await backend.restoredKey(algorithm, for: .identity)
      let restored = try await backend.makePrivateKey(
        algorithm, for: .identity, restoring: key.rawRepresentation)
      #expect(restored.publicKey == key.publicKey && restored.protection == .software)
    }
    for algorithm in EncryptionPublicKey.Algorithm.allCases {
      let key = try await backend.restoredEncryptionKey(algorithm)
      let restored = try await backend.makeEncryptionKey(algorithm, restoring: key.rawRepresentation)
      #expect(restored.publicKey == key.publicKey)
    }
  }

  @Test func legacyKeysAreRestoredButNeverGenerated() async throws {
    for algorithm in PublicKey.Algorithm.allCases where algorithm.isLegacy {
      await #expect(throws: DiemError.unsupportedAlgorithm) {
        try await backend.makePrivateKey(algorithm, for: .device)
      }
      await #expect(throws: DiemError.unsupportedAlgorithm) {
        try await backend.makePrivateKey(algorithm, for: .device, restoring: nil)
      }
      await #expect(throws: DiemError.unsupportedAlgorithm) {
        try await IdentityPrivateKey.generate(algorithm, using: backend)
      }
      await #expect(throws: DiemError.unsupportedAlgorithm) {
        try await DevicePrivateKey.generate(algorithm, using: backend)
      }
      let key = try await backend.restoredKey(algorithm, for: .device)
      let restored = try await backend.makePrivateKey(algorithm, for: .device, restoring: key.rawRepresentation)
      try await SignedMessage(signing: [1], with: restored).verify(by: key.publicKey, using: backend)
    }
    for algorithm in EncryptionPublicKey.Algorithm.allCases where algorithm.isLegacy {
      await #expect(throws: DiemError.unsupportedAlgorithm) { try await backend.makeEncryptionKey(algorithm) }
      await #expect(throws: DiemError.unsupportedAlgorithm) {
        try await backend.makeEncryptionKey(algorithm, restoring: nil)
      }
      let key = try await backend.restoredEncryptionKey(algorithm)
      let restored = try await backend.makeEncryptionKey(algorithm, restoring: key.rawRepresentation)
      // Legacy recipients open what was sealed to them but are never sealed to.
      await #expect(throws: DiemError.unsupportedAlgorithm) {
        try await backend.seal([1, 2], to: key.publicKey, context: [3])
      }
      let box = try LegacySealing.seal([1, 2], to: key.publicKey, context: [3])
      #expect(try await restored.open(box, context: [3]) == [1, 2])
    }
  }

  @Test func defaultsArePostQuantum() async throws {
    #expect(try await backend.makePrivateKey(for: .device).publicKey.algorithm == .mlDSA65)
    #expect(try await backend.makePrivateKey(for: .identity).publicKey.algorithm == .mlDSA87)
    #expect(try await backend.makeEncryptionKey().publicKey.algorithm == .xWing)
    #expect(try await IdentityPrivateKey.generate(using: backend).publicKey.key.algorithm == .mlDSA87)
    #expect(try await DevicePrivateKey.generate(using: backend).publicKey.key.algorithm == .mlDSA65)
  }

  /// Diem Web signs ML-DSA-87 and ML-DSA-65 with @noble/post-quantum, hedged; Swift verifies
  /// its output.
  @Test(arguments: [("web-ml-dsa-87.json", PublicKey.Algorithm.mlDSA87), ("web-ml-dsa-65.json", .mlDSA65)])
  func webMLDSASignatureVerifies(file: String, algorithm: PublicKey.Algorithm) async throws {
    struct Fixture: Decodable { let entropy, message, signature: String }
    func bytes(_ hex: String) -> [UInt8] {
      stride(from: 0, to: hex.count, by: 2).map { UInt8(hex.dropFirst($0).prefix(2), radix: 16)! }
    }
    let url = URL(filePath: #filePath).deletingLastPathComponent()
      .appending(path: "../Vectors/\(file)")
    let fixture = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url))
    let identity = try await IdentitySeed(entropy: bytes(fixture.entropy)).identityKey(algorithm, using: backend)
    let key = identity.publicKey.key
    var signature = bytes(fixture.signature)
    #expect(try await backend.isValidSignature(signature, for: bytes(fixture.message), by: key))
    signature[0] ^= 1
    #expect(try await !backend.isValidSignature(signature, for: bytes(fixture.message), by: key))
  }

  @Test func publicKeyEncodingIsPurposeAndAlgorithmQualified() async throws {
    let key = try await backend.restoredKey(.ed25519, for: .device).publicKey
    #expect(try PublicKey(encoding: key.encoding) == key)
    #expect(key.id == Digest(hashing: key.encoding))
    // The same key material for another purpose is another key with another ID.
    let asIdentity = try PublicKey(
      purpose: .identity, algorithm: .ed25519, rawRepresentation: key.rawRepresentation)
    #expect(asIdentity != key && asIdentity.id != key.id)
    let encryption = try await backend.restoredEncryptionKey(.x25519).publicKey
    // Same length, different role: the purpose and algorithm codes keep the roles apart.
    #expect(throws: DiemError.invalidKey) { try PublicKey(encoding: encryption.encoding) }
    #expect(throws: DiemError.invalidKey) { try EncryptionPublicKey(encoding: key.encoding) }
    #expect(throws: DiemError.invalidKey) {
      try PublicKey(purpose: .device, algorithm: .p256, rawRepresentation: [UInt8](repeating: 5, count: 65))
    }
  }

  @Test func keysActOnlyForTheirPurpose() async throws {
    let identityKey = try await backend.makePrivateKey(for: .identity)
    let deviceKey = try await backend.makePrivateKey(for: .device)
    #expect(throws: DiemError.invalidKey) { try DevicePrivateKey(identityKey) }
    #expect(throws: DiemError.invalidKey) { try IdentityPrivateKey(deviceKey) }
    #expect(throws: DiemError.invalidKey) { try DevicePublicKey(identityKey.publicKey) }
    #expect(throws: DiemError.invalidKey) { try IdentityPublicKey(deviceKey.publicKey) }
  }

  @Test(arguments: EncryptionPublicKey.Algorithm.allCases)
  func sealedBoxesOpenOnlyWithTheirContext(algorithm: EncryptionPublicKey.Algorithm) async throws {
    let key = try await backend.restoredEncryptionKey(algorithm)
    let box = algorithm.isLegacy
      ? try LegacySealing.seal([1, 2, 3], to: key.publicKey, context: [9])
      : try await backend.seal([1, 2, 3], to: key.publicKey, context: [9])
    #expect(try await key.open(box, context: [9]) == [1, 2, 3])
    await #expect(throws: DiemError.decryptionFailed) { try await key.open(box, context: [8]) }
  }

  @Test func p256SignaturesEnforceCanonicalLowS() async throws {
    let key = try await backend.restoredKey(.p256, for: .device)
    let message = Array("canonical-p256".utf8)
    for attempt in 0..<16 {
      let payload = message + [UInt8(attempt)]
      let signed = try await SignedMessage(signing: payload, with: key)
      #expect(P256Signature.isCanonical(signed.signature))
      try await signed.verify(by: key.publicKey, using: backend)

      let malleable = try P256Signature.negateS(signed.signature)
      #expect(!P256Signature.isCanonical(malleable))
      #expect(try await !backend.isValidSignature(malleable, for: payload, by: key.publicKey))
      await #expect(throws: DiemError.invalidSignature) {
        try await SignedMessage(message: payload, signature: malleable)
          .verify(by: key.publicKey, using: backend)
      }
      #expect(try P256Signature.normalize(malleable) == signed.signature)
    }

    // Even a custom PrivateKey closure returning high-S is normalized by PrivateKey.signature(for:).
    let lowS = try await key.signature(for: message)
    let highS = try P256Signature.negateS(lowS)
    let customKey = PrivateKey(publicKey: key.publicKey, protection: .nonExportable, rawRepresentation: nil) { _ in
      highS
    }
    let normalized = try await customKey.signature(for: message)
    #expect(normalized == lowS && P256Signature.isCanonical(normalized))

    // Boundary checks on r and s: 0, floor(n/2), floor(n/2) + 1, n.
    let one: [UInt8] = [UInt8](repeating: 0, count: 31) + [1]
    let zero: [UInt8] = [UInt8](repeating: 0, count: 32)
    let halfN: [UInt8] = [
      0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
    ]
    var halfNPlusOne = halfN
    halfNPlusOne[31] += 1
    let orderN: [UInt8] = [
      0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ]
    #expect(P256Signature.isCanonical(one + halfN))
    #expect(!P256Signature.isCanonical(one + halfNPlusOne))
    #expect(try P256Signature.normalize(one + halfNPlusOne) == one + halfN)
    for invalid in [zero + one, one + zero, orderN + one, one + orderN, [UInt8](repeating: 1, count: 63)] {
      #expect(!P256Signature.isCanonical(invalid))
      #expect(throws: DiemError.invalidSignature) { try P256Signature.normalize(invalid) }
    }
  }
}
