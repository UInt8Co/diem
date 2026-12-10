@testable import Diem
import DiemTesting
import Foundation
import Testing

@Suite struct IdentityTests {
  let backend = TestBackend()

  @Test func newIdentityPublishesAVerifiableProfileAndProofs() async throws {
    let identity = try await TestIdentity(.data([1, 2, 3]), using: backend)
    let profile = try ProfileRecord(encoding: identity.profile.encoding)
    #expect(profile == identity.profile)
    #expect(profile.content == .data([1, 2, 3]) && profile.revision == 1 && profile.generation == 1)
    #expect(profile.previousDigest == nil && profile.id == identity.identityKey?.publicKey.id)
    try await profile.verify(using: backend)

    let proof = try ProofRecord(encoding: try await identity.prove(.bytes([7]), for: .test).encoding)
    #expect(proof.application == .test && proof.value == .bytes([7]))
    #expect(proof.deviceID == identity.deviceKey.publicKey.id)
    try await proof.verify(against: profile, using: backend)

    let stranger = try await TestIdentity(.data([]), using: backend)
    await #expect(throws: DiemError.identityMismatch) {
      try await proof.verify(against: stranger.profile, using: backend)
    }
  }

  @Test func updatesChainRevisions() async throws {
    var identity = try await TestIdentity(.data([1]), using: backend)
    let first = identity.profile
    let second = try await identity.update(.data([2]))
    #expect(second.revision == 2 && second.previousDigest == first.digest && second.content == .data([2]))
    try await second.verify(using: backend)
  }

  @Test func chosenLifetimesSurvivePublicationRenewalAndReopening() async throws {
    let day: UInt64 = 86400
    var owner = try await TestIdentity(.data([1]), profileLifetime: 90 * day,
      deviceLifetime: 90 * day, using: backend)
    #expect(owner.profile.validity.lifetime == 90 * day)
    #expect(owner.profile.devices[0].validity.lifetime == 90 * day)
    backend.advance(by: 60 * day)
    try await owner.profile.verify(using: backend)
    // A device cannot publish beyond its certificate without the identity key.
    var device = try await TestIdentity(profile: owner.profile, deviceKey: owner.deviceKey,
      profileLifetime: 90 * day, using: backend)
    #expect(try await device.update(.data([2])).validity.lifetime == 30 * day)
    try await owner.renew()
    #expect(owner.profile.validity.lifetime == 90 * day)
    backend.advance(by: 91 * day)
    await #expect(throws: DiemError.expired) { try await owner.profile.verify(using: backend) }
    var reopened = try await TestIdentity(profile: owner.profile, deviceKey: owner.deviceKey,
      identityKey: owner.identityKey, profileLifetime: 120 * day, deviceLifetime: 180 * day,
      using: backend)
    try await reopened.renew().verify(using: backend)
    #expect(reopened.profile.validity.lifetime == 120 * day)
    #expect(reopened.profile.devices[0].validity.lifetime == 180 * day)
  }

  @Test func invalidLifetimesFailWithoutArithmeticOverflow() async throws {
    for lifetime: UInt64 in [0, UInt64(Int64.max), UInt64.max] {
      await #expect(throws: DiemError.invalidValidity) {
        try await TestIdentity(.data([]), profileLifetime: lifetime, using: backend)
      }
      await #expect(throws: DiemError.invalidValidity) {
        try await TestIdentity(.data([]), deviceLifetime: lifetime, using: backend)
      }
    }
  }

  @Test func addedDeviceSignsProfilesAndProofsWithoutTheIdentityKey() async throws {
    var owner = try await TestIdentity(.data([1]), using: backend)
    let laptopKey = try await DevicePrivateKey.restored(.p256, using: backend)
    let added = try await owner.add(laptopKey.publicKey)
    #expect(added.devices.count == 2 && added.generation == 1)

    var laptop = try await TestIdentity(profile: added, deviceKey: laptopKey, using: backend)
    #expect(laptop.identityKey == nil)
    let updated = try await laptop.update(.data([9]))
    #expect(updated.signer == laptopKey.publicKey)
    try await updated.verify(using: backend)
    try await laptop.prove(.bytes([4]), for: .test).verify(against: updated, using: backend)
    await #expect(throws: DiemError.identityKeyRequired) {
      try await laptop.add(try await DevicePrivateKey.generate(using: backend).publicKey)
    }
  }

  @Test func removingADeviceStartsANewGeneration() async throws {
    var owner = try await TestIdentity(.data([1]), using: backend)
    let lostKey = try await DevicePrivateKey.generate(using: backend)
    let withLost = try await owner.add(lostKey.publicKey)
    let lost = try await TestIdentity(profile: withLost, deviceKey: lostKey, using: backend)
    let staleProof = try await lost.prove(.bytes([1]), for: .test)

    let without = try await owner.remove(lostKey.publicKey.id)
    #expect(without.generation == 2 && without.devices.count == 1)
    await #expect(throws: DiemError.deviceNotListed) {
      try await staleProof.verify(against: without, using: backend)
    }
    await #expect(throws: DiemError.deviceNotListed) {
      try await TestIdentity(profile: without, deviceKey: lostKey, using: backend)
    }
    await #expect(throws: DiemError.identityMismatch) {
      try await owner.remove(owner.deviceKey.publicKey.id)
    }
  }

  @Test func profilesAndCertificatesExpire() async throws {
    var owner = try await TestIdentity(.data([1]), using: backend)
    let otherKey = try await DevicePrivateKey.generate(using: backend)
    var other = try await TestIdentity(
      profile: try await owner.add(otherKey.publicKey), deviceKey: otherKey, using: backend)

    backend.advance(by: ProfileRecord.defaultLifetime)
    await #expect(throws: DiemError.expired) { try await owner.profile.verify(using: backend) }
    // A lapsed profile still verifies at its own start; currency is the caller's check.
    let lapsed = try await ProfileRecord(verifying: owner.profile.encoding, using: backend)
    #expect(lapsed == owner.profile && !lapsed.validity.contains(backend.now))
    var tampered = owner.profile.encoding
    tampered[tampered.count - 1] ^= 1
    await #expect(throws: (any Error).self) {
      try await ProfileRecord(verifying: tampered, using: backend)
    }
    try await other.renew().verify(using: backend)

    backend.advance(by: DeviceCertificate.defaultLifetime)
    await #expect(throws: DiemError.expired) { try await other.update(.data([2])) }
    // The identity key reissues expired certificates on update.
    let renewed = try await owner.update(.data([3]))
    try await renewed.verify(using: backend)
    #expect(renewed.devices.count == 2)
  }

  @Test func decodingRejectsMixedIdentitiesAndGenerations() async throws {
    let alice = try await TestIdentity(.data([]), using: backend)
    let bob = try await TestIdentity(.data([]), using: backend)
    func mixed(key: ProfileRecord, devices: ProfileRecord, content: ProfileRecord) -> [UInt8] {
      CBOR.map([
        .unsigned(0): .text("Diem/profile"), .unsigned(1): .unsigned(5), .unsigned(2): .bytes(key.identityKey.key.encoding),
        .unsigned(3): .array(devices.devices.map { .bytes($0.encoding) }), .unsigned(4): .bytes(content.signedContent.encoding),
      ]).encoded
    }
    #expect(throws: DiemError.identityMismatch) {
      try ProfileRecord(encoding: mixed(key: alice.profile, devices: bob.profile, content: alice.profile))
    }
    #expect(throws: DiemError.identityMismatch) {
      try ProfileRecord(encoding: mixed(key: alice.profile, devices: alice.profile, content: bob.profile))
    }
    var owner = alice
    let removedKey = try await DevicePrivateKey.generate(using: backend)
    let first = try await owner.add(removedKey.publicKey)
    let second = try await owner.remove(removedKey.publicKey.id)
    #expect(throws: DiemError.identityMismatch) {
      try ProfileRecord(encoding: mixed(key: first, devices: first, content: second))
    }
  }

  @Test func profileRejectsDuplicateDeviceMaterialWithDifferentExtensionFields() async throws {
    let owner = try await TestIdentity(.data([]), using: backend)
    let identityKey = try #require(owner.identityKey)
    let original = owner.deviceKey.publicKey
    var keyFields = try CBOR(decoding: original.key.encoding).recordValue(requiredKeys: 0..<5)
    keyFields[100] = .text("duplicate-material")
    let extended = try DevicePublicKey(PublicKey(encoding: keyFields.value.encoded))
    #expect(extended != original && extended.id != original.id)
    let duplicateCert = try await DeviceCertificate.issue(
      by: identityKey, for: extended, generation: owner.profile.generation,
      validity: owner.profile.devices[0].validity)
    let forged = CBOR.map([
      .unsigned(0): .text("Diem/profile"),
      .unsigned(1): .unsigned(5),
      .unsigned(2): .bytes(owner.profile.identityKey.key.encoding),
      .unsigned(3): .array([.bytes(owner.profile.devices[0].encoding), .bytes(duplicateCert.encoding)]),
      .unsigned(4): .bytes(owner.profile.signedContent.encoding),
    ]).encoded
    #expect(throws: DiemError.invalidEncoding) {
      try ProfileRecord(encoding: forged)
    }
  }

  @Test(arguments: PublicKey.Algorithm.allCases)
  func softwareIdentityRestoresFromItsRecoverySecret(algorithm: PublicKey.Algorithm) async throws {
    let key = try await IdentityPrivateKey.restored(algorithm, using: backend)
    let secret = try #require(key.rawRepresentation)
    let restored = try await IdentityPrivateKey(
      backend.makePrivateKey(algorithm, for: .identity, restoring: secret))
    #expect(restored.publicKey == key.publicKey)
    #expect(restored.protection == .software)

    let identity = try await TestIdentity(.data([1]), identityKey: restored,
      deviceKey: .generate(using: backend), using: backend)
    try await identity.profile.verify(using: backend)
    #expect(identity.profile.id == key.publicKey.id)
  }

  @Test(arguments: [KeyProtection.hardware, .nonExportable])
  func protectedKeysCannotExport(protection: KeyProtection) async throws {
    let software = try await backend.restoredKey(.p256, for: .identity)
    let protected = PrivateKey(publicKey: software.publicKey,
      protection: protection, rawRepresentation: software.rawRepresentation,
      sign: { _ in throw DiemError.invalidKey })
    #expect(protected.rawRepresentation == nil)
    #expect(try IdentityPrivateKey(protected).rawRepresentation == nil)
  }

  @Test func identityKeyMaterialNeverActsAsADevice() async throws {
    let identityKey = try await backend.makePrivateKey(for: .identity)
    let sameMaterial = try DevicePrivateKey(
      await backend.makePrivateKey(identityKey.publicKey.algorithm, for: .device, restoring: identityKey.rawRepresentation))
    await #expect(throws: DiemError.identityMismatch) {
      try await TestIdentity(.data([]), identityKey: IdentityPrivateKey(identityKey), deviceKey: sameMaterial,
        using: backend)
    }
    var owner = try await TestIdentity(.data([]), identityKey: IdentityPrivateKey(identityKey),
      deviceKey: .generate(using: backend), using: backend)
    await #expect(throws: DiemError.identityMismatch) { try await owner.add(sameMaterial.publicKey) }
  }

  @Test func committedVectorsDecodeAndVerify() async throws {
    struct Fixture: Decodable {
      struct Vector: Decodable {
        /// P-256 only: the same records signed high-S, as before Diem enforced low-S.
        struct HighS: Decodable { let profile, proof: String }
        let profile, proof, identityID: String
        let highS: HighS?
      }
      let now: UInt64
      let application: String
      let vectors: [Vector]
    }
    func bytes(_ hex: String) -> [UInt8] {
      var result: [UInt8] = []
      var index = hex.startIndex
      while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        result.append(UInt8(hex[index..<next], radix: 16)!)
        index = next
      }
      return result
    }
    let url = URL(filePath: #filePath).deletingLastPathComponent()
      .appending(path: "../Vectors/diem-v5.json")
    let fixture = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url))
    for vector in fixture.vectors {
      let profile = try ProfileRecord(encoding: bytes(vector.profile))
      #expect(profile.id.bytes == bytes(vector.identityID))
      try await profile.verify(using: backend, at: fixture.now)
      let proof = try ProofRecord(encoding: bytes(vector.proof))
      try await proof.verify(against: profile, using: backend, at: fixture.now)
      #expect(proof.application.name == fixture.application)
      #expect(profile.fields.applications.keys.map(\.name) == [fixture.application])
      guard let highS = vector.highS else { continue }
      // The stored profile verifies exactly as stored; the fresh proof is refused.
      let stored = try ProfileRecord(encoding: bytes(highS.profile))
      try await stored.verify(using: backend, at: fixture.now)
      #expect(stored.encoding == bytes(highS.profile) && stored.digest == profile.digest)
      try await proof.verify(against: stored, using: backend, at: fixture.now)
      await #expect(throws: DiemError.invalidSignature) {
        try await ProofRecord(encoding: bytes(highS.proof))
          .verify(against: profile, using: backend, at: fixture.now)
      }
    }
    #expect(fixture.vectors.contains { $0.highS != nil })
  }
}

@Suite struct ProfileSizeTests {
  let backend = TestBackend()

  @Test func signingRefusesAProfileGrownPastTheDecoderBound() async throws {
    var identity = try await TestIdentity(.data([]), using: backend)
    var added = 0
    var failure: DiemError?
    // Under an ML-DSA-87 identity every ML-DSA-65 device adds a certificate of 6,678 bytes:
    // 128 would be about 855 KB.
    while added < ProfileRecord.maximumDevices - 1 {
      do {
        try await identity.add(DevicePrivateKey.generate(using: backend).publicKey)
        added += 1
        #expect(identity.profile.encoding.count <= CBOR.maximumBytes)
      } catch let error as DiemError {
        failure = error
        break
      }
    }
    #expect(failure == .invalidEncoding)
    #expect(added + 1 == 38)
    // The refused revision was not adopted; the last one still decodes.
    #expect(identity.profile.devices.count == added + 1)
    _ = try ProfileRecord(encoding: identity.profile.encoding)
    // Renewal of the full set fits; pruning is what makes room.
    try await identity.renew()
  }

  @Test func signingAcceptsExactlyTheDecoderBound() async throws {
    // Binary-search the longest application field that still signs.
    func profile(_ length: Int) async throws -> ProfileRecord {
      try await TestIdentity(.data([UInt8](repeating: 0, count: length)), using: backend).profile
    }
    var fits = 0
    var refused = CBOR.maximumBytes
    while refused - fits > 1 {
      let middle = (fits + refused) / 2
      do { _ = try await profile(middle); fits = middle } catch DiemError.invalidEncoding {
        refused = middle
      }
    }
    let largest = try await profile(fits)
    #expect(largest.encoding.count == CBOR.maximumBytes)
    #expect(try ProfileRecord(encoding: largest.encoding) == largest)
    await #expect(throws: DiemError.invalidEncoding) { _ = try await profile(fits + 1) }

    // The same bound applies to later revisions, which also carry a previous digest.
    var identity = try await TestIdentity(.data([]), using: backend)
    await #expect(throws: DiemError.invalidEncoding) {
      try await identity.update(.data([UInt8](repeating: 0, count: fits)))
    }
    #expect(identity.profile.revision == 1)
  }
}
