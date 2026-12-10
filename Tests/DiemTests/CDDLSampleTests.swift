@testable import Diem
import DiemProfileHostingClient
import DiemTesting
import Foundation
import Testing

/// Encodings of every record in `CDDL/diem.cddl`, written by the code. Valid samples come
/// from Diem's encoders and decode; invalid samples are altered encodings that Diem's
/// decoders reject. With `CDDL_SAMPLES` set to a path, the samples are written there for
/// `Scripts/check-cddl.rb`, which checks that the CDDL agrees with both.
@Suite struct CDDLSampleTests {
  let backend = TestBackend()

  @Test func samplesMatchTheDecoders() async throws {
    var samples = CDDLSamples()
    let domain = try DomainName("alice.example")
    let fields = ProfileFields(domains: [domain], applications: [.test: .bytes([1])])

    // Keys of every purpose and algorithm.
    let decodeIdentity: ([UInt8]) throws -> Void = { _ = try IdentityPublicKey(PublicKey(encoding: $0)) }
    let decodeDevice: ([UInt8]) throws -> Void = { _ = try DevicePublicKey(PublicKey(encoding: $0)) }
    let decodeEncryption: ([UInt8]) throws -> Void = { _ = try EncryptionPublicKey(encoding: $0) }
    var identities: [TestIdentity] = []
    for algorithm in PublicKey.Algorithm.allCases {
      let identity = try await TestIdentity(fields,
        identityKey: .restored(algorithm, using: backend),
        deviceKey: .restored(algorithm, using: backend), using: backend)
      identities.append(identity)
      let name = "\(algorithm)"
      try await samples.valid("identity-public-key", "\(name)-identity-key", identity.profile.identityKey.key.encoding, decodeIdentity)
      try await samples.valid("device-public-key", "\(name)-device-key", identity.deviceKey.publicKey.key.encoding, decodeDevice)
      try await samples.valid("public-key", "\(name)-key", identity.deviceKey.publicKey.key.encoding) { _ = try PublicKey(encoding: $0) }
      try await samples.invalid("device-public-key", "\(name)-identity-key-as-device", identity.profile.identityKey.key.encoding, decodeDevice)
    }
    for algorithm in EncryptionPublicKey.Algorithm.allCases {
      let key = try await backend.restoredEncryptionKey(algorithm).publicKey.encoding
      try await samples.valid("encryption-public-key", "\(algorithm)-encryption-key", key, decodeEncryption)
      try await samples.invalid("public-key", "\(algorithm)-encryption-key-as-signing", key) { _ = try PublicKey(encoding: $0) }
    }
    let key = identities[0].deviceKey.publicKey.key.encoding
    try await samples.valid("device-public-key", "key-extensions", key.replacing(9, .text("future"))
      .replacing(application: .test, .unsigned(1)), decodeDevice)
    try await samples.invalid("device-public-key", "key-short-raw", key.replacing(4, .bytes([4])), decodeDevice)
    try await samples.invalid("device-public-key", "key-version-2", key.replacing(1, .unsigned(2)), decodeDevice)
    let p384 = try #require(identities.last { $0.deviceKey.publicKey.key.algorithm == .p384 })
      .deviceKey.publicKey.key
    try await samples.invalid("device-public-key", "p384-key-96-bytes",
      p384.encoding.replacing(4, .bytes(Array(p384.rawRepresentation.dropLast()))), decodeDevice)
    try await samples.invalid("device-public-key", "p384-key-p256-length",
      p384.encoding.replacing(4, .bytes(Array(p384.rawRepresentation.prefix(65)))), decodeDevice)
    try await samples.invalid("device-public-key", "key-algorithm-9",
      key.replacing(3, .unsigned(9)), decodeDevice)
    let mlDSA65 = try #require(identities.first { $0.deviceKey.publicKey.key.algorithm == .mlDSA65 })
      .deviceKey.publicKey.key
    try await samples.invalid("device-public-key", "mlDSA87-key-mlDSA65-length",
      mlDSA65.encoding.replacing(3, .unsigned(8)), decodeDevice)
    try await samples.invalid("device-public-key", "key-text-key-not-an-id", key.adding(.text("Not An ID"), .unsigned(1)), decodeDevice)

    // Certificates, profiles and proofs.
    let decodeProfile: ([UInt8]) throws -> Void = { _ = try ProfileRecord(encoding: $0) }
    let decodeProof: ([UInt8]) throws -> Void = { _ = try ProofRecord(encoding: $0) }
    for identity in identities {
      let name = "\(identity.profile.identityKey.key.algorithm)"
      let profile = identity.profile
      let certificate = profile.devices[0]
      try await samples.valid("device-certificate", "\(name)-certificate", certificate.encoding) { _ = try DeviceCertificate(encoding: $0) }
      try await samples.valid("signed-message", "\(name)-signed-message", certificate.encoding) { _ = try SignedMessage(encoding: $0) }
      try await samples.valid("device-certificate-message", "\(name)-certificate-message", certificate.signedMessage.message) { _ in }
      try await samples.valid("profile", "\(name)-profile", profile.encoding, decodeProfile)
      try await samples.valid("profile-content", "\(name)-profile-content", profile.record.signedContent.message) { _ in }
      let proof = try await identity.prove(.bytes([2]), for: .test)
      try await samples.valid("proof", "\(name)-proof", proof.encoding, decodeProof)
      try await samples.valid("proof-message", "\(name)-proof-message", proof.signedMessage.message) { _ in }
      try await samples.invalid("proof", "\(name)-profile-as-proof", profile.encoding, decodeProof)
    }
    var alice = identities[0]
    let laptop = try await DevicePrivateKey.restored(.ed25519, using: backend)
    _ = try await alice.add(laptop.publicKey)
    _ = try await alice.update(ProfileFields(domains: [domain, try DomainName("a.example")]))
    try await samples.valid("profile", "profile-revision-3", alice.profile.encoding, decodeProfile)
    try await samples.valid("profile-fields", "profile-fields", fields.encoding) { _ = try ProfileFields(encoding: $0) }
    try await samples.invalid("profile-fields", "profile-fields-diem-key",
      fields.encoding.replacing(10, .unsigned(1))) { _ = try ProfileFields(encoding: $0) }

    let profile = alice.profile.encoding
    func content(_ edit: ([UInt8]) throws -> [UInt8]) throws -> [UInt8] {
      let signed = try CBOR(decoding: profile).mapValue()[.unsigned(4)]!.bytesValue()
      let message = try CBOR(decoding: signed).mapValue()[.unsigned(0)]!.bytesValue()
      return try profile.replacing(4, .bytes(signed.replacing(0, .bytes(edit(message)))))
    }
    try await samples.invalid("profile", "profile-uppercase-domain",
      content { try $0.replacing(9, .array([.text("Alice.example")])) }, decodeProfile)
    try await samples.invalid("profile", "profile-short-previous-digest",
      content { try $0.replacing(6, .bytes(Array(repeating: 0, count: 31))) }, decodeProfile)
    try await samples.invalid("profile", "profile-revision-0", content { try $0.replacing(5, .unsigned(0)) }, decodeProfile)
    try await samples.invalid("profile", "profile-without-not-before", content { try $0.replacing(7, nil) }, decodeProfile)
    try await samples.invalid("profile", "profile-mistagged-content",
      content { try $0.replacing(0, .text("Diem/proof")) }, decodeProfile)
    try await samples.invalid("profile", "profile-without-devices", profile.replacing(3, .array([])), decodeProfile)

    let proof = try await alice.prove(.bytes([2]), for: .test)
    func proofMessage(_ edit: ([UInt8]) throws -> [UInt8]) throws -> [UInt8] {
      try proof.encoding.replacing(0, .bytes(edit(proof.signedMessage.message)))
    }
    try await samples.invalid("proof", "proof-two-applications",
      proofMessage { try $0.replacing(application: try ApplicationID("org.example.other"), .null) }, decodeProof)
    try await samples.invalid("proof", "proof-no-application",
      proofMessage { try $0.replacing(application: .test, nil) }, decodeProof)

    // Identity successions: from each identity algorithm, ML-DSA-87 included, to ML-DSA-87.
    let decodeSuccession: ([UInt8]) throws -> Void = { _ = try IdentitySuccession(encoding: $0) }
    let successor = try await IdentityPrivateKey.generate(using: backend)
    var successions: [IdentitySuccession] = []
    for algorithm in PublicKey.Algorithm.allCases {
      let succession = try await IdentitySuccession(
        from: .restored(algorithm, using: backend), to: successor)
      successions.append(succession)
      try await samples.valid("identity-succession", "\(algorithm)-succession", succession.encoding) {
        _ = try await IdentitySuccession(verifying: $0, using: self.backend)
      }
      try await samples.valid("identity-succession-statement", "\(algorithm)-succession-statement",
        succession.statement) { _ in }
    }
    let succession = successions[0]
    func statement(_ edit: ([UInt8]) throws -> [UInt8]) throws -> [UInt8] {
      try succession.encoding.replacing(0, .bytes(edit(succession.statement)))
    }
    try await samples.valid("identity-succession", "succession-extensions",
      succession.encoding.replacing(3, .text("future")).replacing(application: .test, .unsigned(1)),
      decodeSuccession)
    try await samples.valid("identity-succession", "succession-statement-extensions",
      statement { try $0.replacing(4, .null).replacing(application: .test, .unsigned(1)) }, decodeSuccession)
    try await samples.invalid("identity-succession", "succession-without-successor-signature",
      succession.encoding.replacing(2, nil), decodeSuccession)
    try await samples.invalid("identity-succession", "certificate-as-succession",
      identities[0].profile.devices[0].encoding, decodeSuccession)
    try await samples.invalid("identity-succession", "succession-mistagged",
      statement { try $0.replacing(0, .text("Diem/device")) }, decodeSuccession)
    try await samples.invalid("identity-succession", "succession-version-2",
      statement { try $0.replacing(1, .unsigned(2)) }, decodeSuccession)
    try await samples.invalid("identity-succession", "succession-without-successor",
      statement { try $0.replacing(3, nil) }, decodeSuccession)
    try await samples.invalid("identity-succession", "succession-device-key-successor",
      statement { try $0.replacing(3, .bytes(identities[0].deviceKey.publicKey.key.encoding)) },
      decodeSuccession)
    try await samples.invalid("device-certificate", "succession-as-certificate", succession.encoding) {
      _ = try DeviceCertificate(encoding: $0)
    }

    // Hosting transfers: an Ed25519 identity's names move to its ML-DSA-87 successor.
    let decodeTransfer: ([UInt8]) throws -> Void = { _ = try HostingSuccession(encoding: $0) }
    let successorIdentity = try await TestIdentity(fields, identityKey: successor,
      deviceKey: .generate(using: backend), using: backend)
    let transfer = try HostingSuccession(succession: succession, profile: successorIdentity.profile)
    try await samples.valid("hosting-succession", "hosting-succession", transfer.encoding) {
      try await HostingSuccession(encoding: $0).verify(using: self.backend)
    }
    try await samples.valid("hosting-succession", "hosting-succession-extensions",
      transfer.encoding.replacing(4, .text("future")).replacing(application: .test, .unsigned(1)),
      decodeTransfer)
    try await samples.invalid("hosting-succession", "hosting-succession-mistagged",
      transfer.encoding.replacing(0, .text("Diem/identity-succession")), decodeTransfer)
    try await samples.invalid("hosting-succession", "hosting-succession-version-2",
      transfer.encoding.replacing(1, .unsigned(2)), decodeTransfer)
    try await samples.invalid("hosting-succession", "hosting-succession-without-profile",
      transfer.encoding.replacing(3, nil), decodeTransfer)
    try await samples.invalid("hosting-succession", "hosting-succession-profile-as-succession",
      transfer.encoding.replacing(2, .bytes(successorIdentity.profile.encoding)), decodeTransfer)
    try await samples.invalid("hosting-succession", "succession-as-hosting-succession",
      succession.encoding, decodeTransfer)

    // Identity seeds.
    for algorithm in [PublicKey.Algorithm.ed25519, .mlDSA65, .mlDSA87] {
      try await samples.valid("identity-seed-info", "\(algorithm)-seed-info", IdentitySeed.derivationInfo(for: algorithm)) { _ in }
    }
    let seed = try IdentitySeed(entropy: Array(repeating: 8, count: 32))
    let seeded = try await TestIdentity(fields, identityKey: seed.identityKey(.ed25519, using: backend),
      deviceKey: .restored(.ed25519, using: backend), using: backend)
    let recipient = try await backend.makeEncryptionKey()
    let sealed = try await seed.sealed(to: recipient.publicKey, identity: seeded.profile.identityKey, using: backend)
    try await samples.valid("sealed-identity-seed", "sealed-seed", sealed.encoding) { _ = try SealedIdentitySeed(encoding: $0) }
    try await samples.valid("sealed-identity-seed-context", "sealed-seed-context",
      SealedIdentitySeed.context(identityKey: seeded.profile.identityKey, recipient: recipient.publicKey)) { _ in }

    // Device linking: a new device asks to join `seeded`, which certifies it and grants it.
    let xwingRecipient = try await backend.makeEncryptionKey(.xWing)
    let xwingSealed = try await seed.sealed(to: xwingRecipient.publicKey, identity: seeded.profile.identityKey, using: backend)
    let newDevice = try await DevicePrivateKey.restored(.ed25519, using: backend)
    let request = try DeviceLinkRequest(device: newDevice.publicKey, recipient: xwingRecipient.publicKey,
      label: "Desktop", verifies: [.ed25519])
    let code = try DeviceLinkCode(requestDigest: request.digest, secret: Array(0..<32))
    let decodeRequest: ([UInt8]) throws -> Void = { _ = try DeviceLinkRequest(encoding: $0) }
    let decodeCode: ([UInt8]) throws -> Void = { _ = try DeviceLinkCode(encoding: $0) }
    let decodeContext: ([UInt8]) throws -> Void = { _ = try DeviceLinkContext(encoding: $0) }
    let decodeGrant: ([UInt8]) throws -> Void = { _ = try DeviceLinkGrant(encoding: $0) }
    try await samples.valid("device-link-request", "link-request-xwing", request.encoding, decodeRequest)
    try await samples.valid("device-link-code", "link-code", code.encoding, decodeCode)
    try await samples.valid("device-link-context", "link-context", DeviceLinkContext(code: code).encoding, decodeContext)
    try await samples.invalid("device-link-context", "link-code-as-context", code.encoding, decodeContext)
    try await samples.invalid("device-link-code", "link-code-short-secret",
      code.encoding.replacing(3, .bytes(Array(0..<16))), decodeCode)
    for algorithm in [EncryptionPublicKey.Algorithm.x25519, .p256] {
      let legacy = try await backend.restoredEncryptionKey(algorithm).publicKey
      try await samples.invalid("device-link-request", "link-request-\(algorithm)-recipient",
        request.encoding.replacing(3, .bytes(legacy.encoding)), decodeRequest)
    }
    try await samples.invalid("device-link-request", "link-request-empty-label",
      request.encoding.replacing(4, .text("")), decodeRequest)
    try await samples.invalid("device-link-request", "link-request-verifies-nothing",
      request.encoding.replacing(5, .array([])), decodeRequest)
    try await samples.invalid("device-link-request", "link-request-unknown-algorithm",
      request.encoding.replacing(5, .array([.unsigned(3)])), decodeRequest)

    var approver = seeded
    _ = try await approver.add(newDevice.publicKey)
    let grants = [
      ("link-grant", try DeviceLinkGrant(profile: approver.profile, domain: domain)),
      ("link-grant-seed-application", try DeviceLinkGrant(profile: approver.profile, domain: domain,
        seed: xwingSealed, applications: [.test: .map([.unsigned(1): .unsigned(2)])])),
    ]
    for (label, grant) in grants {
      try await samples.valid("device-link-grant", label, grant.encoding, decodeGrant)
      let response = try await DeviceLinkResponse.seal(grant, as: ProfileRecord.self, for: request,
        code: code, using: backend) { _, _ in }
      try await samples.valid("device-link-response", "\(label)-xwing-response", response) {
        _ = try await DeviceLinkResponse.open($0, as: ProfileRecord.self, recipientKey: xwingRecipient,
          request: request, code: code, using: self.backend) { _, _ in }
      }
      for (name, length) in [("short", 32), ("p256", 65)] {
        try await samples.invalid("device-link-response", "\(label)-response-\(name)-key",
          response.replacing(0, .bytes(Array(repeating: 4, count: length)))) {
          _ = try await DeviceLinkResponse.open($0, as: ProfileRecord.self, recipientKey: xwingRecipient,
            request: request, code: code, using: self.backend) { _, _ in }
        }
      }
    }
    try await samples.invalid("device-link-grant", "link-grant-single-label-domain",
      grants[0].1.encoding.replacing(3, .text("localhost")), decodeGrant)

    try samples.write()
  }
}

/// Samples for `Scripts/check-cddl.rb`: `valid|invalid RULE LABEL HEX` lines.
struct CDDLSamples {
  private var lines: [String] = []

  /// Records an encoding that `decode` accepts.
  mutating func valid(_ rule: String, _ label: String, _ bytes: [UInt8],
    _ decode: ([UInt8]) async throws -> Void) async throws
  {
    try await decode(bytes)
    append("valid", rule, label, bytes)
  }

  /// Records an encoding that `decode` rejects.
  mutating func invalid(_ rule: String, _ label: String, _ bytes: [UInt8],
    _ decode: ([UInt8]) async throws -> Void) async
  {
    await #expect(throws: (any Error).self, "\(label) decodes") { try await decode(bytes) }
    append("invalid", rule, label, bytes)
  }

  private mutating func append(_ expectation: String, _ rule: String, _ label: String, _ bytes: [UInt8]) {
    let digits = Array("0123456789abcdef".utf8)
    let hex = String(decoding: bytes.flatMap { [digits[Int($0 >> 4)], digits[Int($0 & 15)]] }, as: UTF8.self)
    lines.append("\(expectation) \(rule) \(label) \(hex)")
  }

  /// Writes the samples to `CDDL_SAMPLES`, if set.
  func write() throws {
    guard let path = ProcessInfo.processInfo.environment["CDDL_SAMPLES"] else { return }
    try (lines.joined(separator: "\n") + "\n").write(toFile: path, atomically: true, encoding: .utf8)
  }
}

extension [UInt8] {
  /// This canonical map with integer `key` set to `value`, or removed for nil.
  func replacing(_ key: UInt64, _ value: CBOR?) throws -> [UInt8] {
    var map = try CBOR(decoding: self).mapValue()
    map[.unsigned(key)] = value
    return CBOR.map(map).encoded
  }

  /// This canonical map with `application`'s field set to `value`, or removed for nil.
  func replacing(application: ApplicationID, _ value: CBOR?) throws -> [UInt8] {
    var map = try CBOR(decoding: self).mapValue()
    map[.text(application.name)] = value
    return CBOR.map(map).encoded
  }

  /// This canonical map with an arbitrary `key`, which may be one Diem rejects.
  func adding(_ key: CBOR, _ value: CBOR) throws -> [UInt8] {
    var map = try CBOR(decoding: self).mapValue()
    map[key] = value
    return CBOR.map(map).encoded
  }
}
