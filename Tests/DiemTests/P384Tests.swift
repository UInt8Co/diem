@testable import Diem
import DiemTesting
import Foundation
import Testing

/// P-384, the hardware fallback signing algorithm, and the legacy classification.
@Suite struct P384Tests {
  let backend = TestBackend()

  @Test func p384KeysAreUncompressedPoints() async throws {
    let key = try await backend.restoredKey(.p384, for: .device).publicKey
    #expect(key.rawRepresentation.count == 97 && key.rawRepresentation[0] == 4)
    #expect(try PublicKey(encoding: key.encoding) == key)
    var compressed = key.rawRepresentation
    compressed[0] = 3
    for raw in [compressed, Array(key.rawRepresentation.dropLast()), Array(key.rawRepresentation.prefix(65))] {
      #expect(throws: DiemError.invalidKey) {
        try PublicKey(purpose: .device, algorithm: .p384, rawRepresentation: raw)
      }
    }
  }

  @Test func softwareP384IsRestoreOnly() async throws {
    await #expect(throws: DiemError.unsupportedAlgorithm) {
      try await backend.makePrivateKey(.p384, for: .device)
    }
    let key = try await backend.restoredKey(.p384, for: .device)
    let restored = try await backend.makePrivateKey(.p384, for: .device, restoring: key.rawRepresentation)
    #expect(restored.publicKey == key.publicKey && restored.protection == .software)
    let seed = try IdentitySeed.generate(using: backend)
    #expect(throws: DiemError.unsupportedAlgorithm) { try seed.seed(for: .p384) }
    await #expect(throws: DiemError.unsupportedAlgorithm) {
      try await seed.identityKey(.p384, using: backend)
    }
  }

  @Test func p384SignaturesAreLowSUnderEveryPolicy() async throws {
    let key = try await backend.restoredKey(.p384, for: .device)
    for attempt in 0..<16 {
      let signed = try await SignedMessage(signing: [UInt8(attempt)], with: key)
      #expect(signed.signature.count == 96 && P384Signature.isCanonical(signed.signature))
      try await signed.verify(by: key.publicKey, using: backend, policy: .fresh)
      try await signed.verify(by: key.publicKey, using: backend, policy: .stored)
      let highS = SignedMessage(
        message: signed.message, signature: try P384Signature.negateS(signed.signature))
      #expect(!P384Signature.isCanonical(highS.signature))
      #expect(try await !backend.isValidSignature(highS.signature, for: highS.message, by: key.publicKey))
      for policy in [SignaturePolicy.fresh, .stored] {
        await #expect(throws: DiemError.invalidSignature) {
          try await highS.verify(by: key.publicKey, using: backend, policy: policy)
        }
      }
      #expect(try P384Signature.normalize(highS.signature) == signed.signature)
    }

    // A platform signer returning high-S is normalized by PrivateKey.signature(for:).
    let lowS = try await key.signature(for: [1])
    let custom = PrivateKey(publicKey: key.publicKey, protection: .hardware, rawRepresentation: nil) { _ in
      try P384Signature.negateS(lowS)
    }
    #expect(try await custom.signature(for: [1]) == lowS)

    // Boundary checks on r and s: 0, floor(n/2), floor(n/2) + 1, n.
    let one = [UInt8](repeating: 0, count: 47) + [1]
    let zero = [UInt8](repeating: 0, count: 48)
    let orderN = [UInt8](repeating: 0xff, count: 24) + [
      0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2,
      0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
    ]
    let halfN = [0x7f] + [UInt8](repeating: 0xff, count: 23) + [
      0xe3, 0xb1, 0xa6, 0xc0, 0xfa, 0x1b, 0x96, 0xef, 0xac, 0x0d, 0x06, 0xd9,
      0x24, 0x58, 0x53, 0xbd, 0x76, 0x76, 0x0c, 0xb5, 0x66, 0x62, 0x94, 0xb9,
    ]
    var halfNPlusOne = halfN
    halfNPlusOne[47] += 1
    #expect(P384Signature.isCanonical(one + halfN))
    #expect(!P384Signature.isCanonical(one + halfNPlusOne))
    #expect(try P384Signature.normalize(one + halfNPlusOne) == one + halfN)
    for invalid in [zero + one, one + zero, orderN + one, one + orderN, one + one + [0]] {
      #expect(!P384Signature.isCanonical(invalid))
      #expect(throws: DiemError.invalidSignature) { try P384Signature.normalize(invalid) }
    }
    // The P-256 rules do not accept a P-384 signature, nor the reverse.
    let p256One = Array(one.suffix(32))
    #expect(P256Signature.isCanonical(p256One + p256One) && !P384Signature.isCanonical(p256One + p256One))
    #expect(P384Signature.isCanonical(one + one) && !P256Signature.isCanonical(one + one))
  }

  @Test func mlDSAIdentityCertifiesAP384Device() async throws {
    let identity = try await TestIdentity(.data([1]),
      identityKey: .generate(using: backend), deviceKey: .restored(.p384, using: backend),
      using: backend)
    let profile = try await ProfileRecord(verifying: identity.profile.encoding, using: backend)
    #expect(profile.devices[0].device.key.algorithm == .p384)
    let proof = try await identity.prove(.bytes([2]), for: .test)
    try await ProofRecord(encoding: proof.encoding).verify(against: profile, using: backend)

    // The content signed high-S fails even as a stored record.
    let record = identity.profile.record
    let highS = CBOR.record([
      ProfileRecord.cborKeyTag: .text("Diem/profile"), ProfileRecord.cborKeyVersion: .unsigned(5),
      ProfileRecord.cborKeyIdentityKey: .bytes(record.identityKey.key.encoding),
      ProfileRecord.cborKeyDevices: .array(record.devices.map { .bytes($0.encoding) }),
      ProfileRecord.cborKeyContent: .bytes(SignedMessage(message: record.signedContent.message,
        signature: try P384Signature.negateS(record.signedContent.signature)).encoding),
    ]).encoded
    await #expect(throws: DiemError.invalidSignature) {
      try await ProfileRecord(verifying: highS, using: backend)
    }
  }

  @Test func signaturesOfTheWrongLengthAreRefused() async throws {
    for algorithm in PublicKey.Algorithm.allCases {
      let key = try await backend.restoredKey(algorithm, for: .device)
      let signed = try await SignedMessage(signing: [1], with: key)
      #expect(signed.signature.count == algorithm.signatureLength)
      for signature in [signed.signature + [0], Array(signed.signature.dropLast())] {
        for policy in [SignaturePolicy.fresh, .stored] {
          await #expect(throws: DiemError.invalidSignature) {
            try await SignedMessage(message: [1], signature: signature)
              .verify(by: key.publicKey, using: backend, policy: policy)
          }
        }
      }
    }
  }

  @Test func legacyAlgorithmsAreClassified() {
    #expect(PublicKey.Algorithm.allCases.filter(\.isLegacy) == [.ed25519, .p256])
    #expect(EncryptionPublicKey.Algorithm.allCases.filter(\.isLegacy) == [.x25519, .p256])
  }

  @Test func legacyCutoffIsTheStartOf2027() throws {
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = try #require(TimeZone(identifier: "UTC"))
    let date = try #require(calendar.date(from: DateComponents(year: 2027, month: 1, day: 1)))
    #expect(LegacyCutoff.time == UInt64(date.timeIntervalSince1970))
    #expect(!LegacyCutoff.isClosed(at: LegacyCutoff.time - 1))
    #expect(LegacyCutoff.isClosed(at: LegacyCutoff.time))
  }
}
