@testable import Diem
import DiemTesting
import Testing

private struct ChecksumNoteProfile: DomainNamedProfile {
  struct Content: Hashable, Sendable {
    var domain: DomainName
    var note: String
  }

  static var domainCount: ClosedRange<Int> { 1...1 }
  static var applications: Set<ApplicationID> { [.test] }

  let record: ProfileRecord
  let content: Content

  init(record: ProfileRecord) throws {
    try Self.validate(domains: record.fields.domains)
    guard let note = record.fields.applications[.test] else { throw DiemError.invalidEncoding }
    self.record = record
    content = Content(domain: record.fields.domains[0], note: try note.textValue())
  }

  static func fields(for content: Content) throws -> ProfileFields {
    ProfileFields(domains: [content.domain], applications: [.test: .text(content.note)])
  }

  static func content(_ content: Content, replacingDomains domains: [DomainName]) throws -> Content {
    try validate(domains: domains)
    return Content(domain: domains[0], note: content.note)
  }
}

private struct ChecksumStatement: Statement {
  static let application = ApplicationID.test
  let label: String

  init(label: String) { self.label = label }
  init(value: CBOR) throws { label = try value.textValue() }
  var value: CBOR { .text(label) }
}

private func withExtensions(
  _ encoding: [UInt8], requiredKeys: Range<UInt64>,
  integerKey: UInt64, integerValue: CBOR,
  application: ApplicationID, applicationValue: CBOR
) throws -> [UInt8] {
  var record = try CBOR(decoding: encoding).recordValue(requiredKeys: requiredKeys)
  record[integerKey] = integerValue
  record[application] = applicationValue
  return record.value.encoded
}

private func flippingSignatureByte(in encoding: [UInt8]) throws -> [UInt8] {
  var record = try CBOR(decoding: encoding).recordValue(requiredKeys: 0..<2)
  var signature = try record[SignedMessage.cborKeySignature]!.bytesValue()
  signature[0] ^= 1
  record[SignedMessage.cborKeySignature] = .bytes(signature)
  return record.value.encoded
}

private func genericProfileChecksum(_ profile: some Profile) -> Digest { profile.checksum }
private func genericProofChecksum(_ proof: some Proof) -> Digest { proof.checksum }

@Suite struct ChecksumTests {
  let backend = TestBackend()

  @Test func signedMessageChecksumIgnoresOuterExtensionsAndDetectsCoreChanges() async throws {
    let extApp = try ApplicationID("org.example.ext")
    let key = try await backend.makePrivateKey(.ed25519, for: .device)
    let signed = try await SignedMessage(signing: [1, 2, 3], with: key)
    #expect(signed.checksum == Digest(hashing: signed.coreEncoding))
    #expect(signed.checksum == Digest(hashing: signed.encoding))

    let extendedBytes = try withExtensions(
      signed.encoding, requiredKeys: 0..<2,
      integerKey: 2, integerValue: .text("ext-v1"),
      application: extApp, applicationValue: .unsigned(1))
    let extended = try SignedMessage(encoding: extendedBytes)
    #expect(extended.encoding != signed.encoding)
    #expect(extended.checksum == signed.checksum)
    #expect(extended.digest == signed.digest)

    let modifiedBytes = try withExtensions(
      extended.encoding, requiredKeys: 0..<2,
      integerKey: 2, integerValue: .text("ext-v2"),
      application: extApp, applicationValue: .unsigned(2))
    let modified = try SignedMessage(encoding: modifiedBytes)
    #expect(modified.encoding != extended.encoding)
    #expect(modified.encoding != signed.encoding)
    #expect(modified.checksum == signed.checksum)

    var alteredMessageRecord = try CBOR(decoding: signed.encoding).recordValue(requiredKeys: 0..<2)
    alteredMessageRecord[SignedMessage.cborKeyMessage] = .bytes([1, 2, 4])
    let alteredMessage = try SignedMessage(encoding: alteredMessageRecord.value.encoded)
    #expect(alteredMessage.checksum != signed.checksum)

    let alteredSignature = try SignedMessage(encoding: flippingSignatureByte(in: signed.encoding))
    #expect(alteredSignature.checksum != signed.checksum)
    #expect(alteredSignature.digest == signed.digest)
  }

  @Test func deviceCertificateChecksumIgnoresOuterExtensionsAndDetectsCoreChanges() async throws {
    let extApp = try ApplicationID("org.example.ext")
    let identityKey = try await IdentityPrivateKey.generate(.ed25519, using: backend)
    let deviceKey = try await DevicePrivateKey.generate(.ed25519, using: backend)
    let identity = try await TestIdentity(
      .data([1]), identityKey: identityKey, deviceKey: deviceKey, using: backend)
    let cert = identity.profile.devices[0]
    #expect(cert.checksum == cert.signedMessage.checksum)

    let extended = try DeviceCertificate(encoding: withExtensions(
      cert.encoding, requiredKeys: 0..<2,
      integerKey: 2, integerValue: .text("cert-ext-1"),
      application: extApp, applicationValue: .bool(true)))
    #expect(extended.encoding != cert.encoding)
    #expect(extended.checksum == cert.checksum)

    let modified = try DeviceCertificate(encoding: withExtensions(
      extended.encoding, requiredKeys: 0..<2,
      integerKey: 2, integerValue: .text("cert-ext-2"),
      application: extApp, applicationValue: .bool(false)))
    #expect(modified.encoding != extended.encoding)
    #expect(modified.checksum == cert.checksum)

    let alteredSignature = try DeviceCertificate(encoding: flippingSignatureByte(in: cert.encoding))
    #expect(alteredSignature.checksum != cert.checksum)

    let otherDevice = try await DevicePrivateKey.generate(.ed25519, using: backend)
    let otherCert = try await DeviceCertificate.issue(
      by: identityKey, for: otherDevice.publicKey, generation: 1, validity: cert.validity)
    #expect(otherCert.checksum != cert.checksum)
  }

  @Test func profileChecksumIgnoresOuterAndNestedEnvelopesAndDetectsCoreChanges() async throws {
    let extApp = try ApplicationID("org.example.ext")
    let identityKey = try await IdentityPrivateKey.generate(.ed25519, using: backend)
    let deviceKey = try await DevicePrivateKey.generate(.ed25519, using: backend)
    let identity = try await TestIdentity(
      .data([1]), identityKey: identityKey, deviceKey: deviceKey, using: backend)
    let profile = identity.profile
    #expect(profile.checksum == Digest(hashing: profile.coreEncoding))

    // 1. Outer ProfileRecord envelope extensions (integer + ApplicationID).
    let outerExtended = try ProfileRecord(encoding: withExtensions(
      profile.encoding, requiredKeys: 0..<5,
      integerKey: 5, integerValue: .text("outer-1"),
      application: extApp, applicationValue: .unsigned(1)))
    #expect(outerExtended.encoding != profile.encoding)
    #expect(outerExtended.checksum == profile.checksum)

    let outerModified = try ProfileRecord(encoding: withExtensions(
      outerExtended.encoding, requiredKeys: 0..<5,
      integerKey: 5, integerValue: .text("outer-2"),
      application: extApp, applicationValue: .unsigned(2)))
    #expect(outerModified.encoding != outerExtended.encoding)
    #expect(outerModified.checksum == profile.checksum)

    // 2. Inner SignedMessage envelope extensions on devices.
    var deviceExtRecord = try CBOR(decoding: profile.encoding).recordValue(requiredKeys: 0..<5)
    let extendedCertBytes = try withExtensions(
      profile.devices[0].encoding, requiredKeys: 0..<2,
      integerKey: 2, integerValue: .text("dev-1"),
      application: extApp, applicationValue: .unsigned(10))
    deviceExtRecord[ProfileRecord.cborKeyDevices] = .array([.bytes(extendedCertBytes)])
    let deviceExtended = try ProfileRecord(encoding: deviceExtRecord.value.encoded)
    #expect(deviceExtended.encoding != profile.encoding)
    #expect(deviceExtended.checksum == profile.checksum)

    // 3. Inner SignedMessage envelope extensions on signedContent.
    var contentExtRecord = try CBOR(decoding: profile.encoding).recordValue(requiredKeys: 0..<5)
    let extendedContentBytes = try withExtensions(
      profile.signedContent.encoding, requiredKeys: 0..<2,
      integerKey: 2, integerValue: .text("content-1"),
      application: extApp, applicationValue: .unsigned(20))
    contentExtRecord[ProfileRecord.cborKeyContent] = .bytes(extendedContentBytes)
    let contentExtended = try ProfileRecord(encoding: contentExtRecord.value.encoded)
    #expect(contentExtended.encoding != profile.encoding)
    #expect(contentExtended.checksum == profile.checksum)

    // 4. All three envelope layers extended simultaneously.
    var allExtRecord = try CBOR(decoding: profile.encoding).recordValue(requiredKeys: 0..<5)
    allExtRecord[5] = .text("all-outer")
    allExtRecord[extApp] = .unsigned(30)
    allExtRecord[ProfileRecord.cborKeyDevices] = .array([.bytes(extendedCertBytes)])
    allExtRecord[ProfileRecord.cborKeyContent] = .bytes(extendedContentBytes)
    let allExtended = try ProfileRecord(encoding: allExtRecord.value.encoded)
    #expect(allExtended.encoding != profile.encoding)
    #expect(allExtended.checksum == profile.checksum)
    try await allExtended.verify(using: backend)

    // 5. Modifying signatures or core fields changes checksum.
    var alteredContentSigRecord = try CBOR(decoding: profile.encoding).recordValue(requiredKeys: 0..<5)
    alteredContentSigRecord[ProfileRecord.cborKeyContent] = .bytes(
      try flippingSignatureByte(in: profile.signedContent.encoding))
    let alteredContentSig = try ProfileRecord(encoding: alteredContentSigRecord.value.encoded)
    #expect(alteredContentSig.checksum != profile.checksum)

    var alteredDeviceSigRecord = try CBOR(decoding: profile.encoding).recordValue(requiredKeys: 0..<5)
    alteredDeviceSigRecord[ProfileRecord.cborKeyDevices] = .array([
      .bytes(try flippingSignatureByte(in: profile.devices[0].encoding))
    ])
    let alteredDeviceSig = try ProfileRecord(encoding: alteredDeviceSigRecord.value.encoded)
    #expect(alteredDeviceSig.checksum != profile.checksum)

    let secondDevice = try await DevicePrivateKey.generate(.ed25519, using: backend)
    let withSecondDevice = try await identity.adding(secondDevice.publicKey)
    #expect(withSecondDevice.checksum != profile.checksum)

    let otherIdentityKey = try await IdentityPrivateKey.generate(.ed25519, using: backend)
    let otherIdentity = try await TestIdentity(
      .data([1]), identityKey: otherIdentityKey, deviceKey: deviceKey, using: backend)
    #expect(otherIdentity.profile.checksum != profile.checksum)

    // 6. Inner signed extensions (ProfileFields.extensions) ARE signed and DO change checksum.
    var fieldsV1 = ProfileFields.data([1])
    fieldsV1.extensions = [10: .text("signed-v1")]
    var fieldsV2 = ProfileFields.data([1])
    fieldsV2.extensions = [10: .text("signed-v2")]

    let signedV1 = try await ProfileRecord.sign(
      identityKey: profile.identityKey, devices: profile.devices, by: deviceKey,
      revision: 1, previousDigest: nil, validity: profile.validity, fields: fieldsV1)
    let signedV2 = try await ProfileRecord.sign(
      identityKey: profile.identityKey, devices: profile.devices, by: deviceKey,
      revision: 1, previousDigest: nil, validity: profile.validity, fields: fieldsV2)
    #expect(signedV1.checksum != profile.checksum)
    #expect(signedV2.checksum != profile.checksum)
    #expect(signedV1.checksum != signedV2.checksum)
  }

  @Test func profileProtocolDefaultMatchesUnderlyingRecord() async throws {
    let extApp = try ApplicationID("org.example.ext")
    let content = ChecksumNoteProfile.Content(domain: try DomainName("note.example"), note: "hi")
    let identityKey = try await IdentityPrivateKey.generate(.ed25519, using: backend)
    let deviceKey = try await DevicePrivateKey.generate(.ed25519, using: backend)
    let identity = try await BasicIdentity<ChecksumNoteProfile>(
      content, identityKey: identityKey, deviceKey: deviceKey, using: backend)
    let noteProfile = identity.profile

    #expect(noteProfile.checksum == noteProfile.record.checksum)
    #expect(genericProfileChecksum(noteProfile) == noteProfile.record.checksum)
    #expect(genericProfileChecksum(noteProfile.record) == noteProfile.record.checksum)

    let extended = try ChecksumNoteProfile(encoding: withExtensions(
      noteProfile.encoding, requiredKeys: 0..<5,
      integerKey: 5, integerValue: .text("outer"),
      application: extApp, applicationValue: .unsigned(1)))
    #expect(extended.encoding != noteProfile.encoding)
    #expect(extended.checksum == noteProfile.checksum)
    #expect(extended.checksum == extended.record.checksum)
  }

  @Test func proofAndStatementProofChecksumIgnoresOuterExtensionsAndDetectsCoreChanges() async throws {
    let extApp = try ApplicationID("org.example.ext")
    let identityKey = try await IdentityPrivateKey.generate(.ed25519, using: backend)
    let deviceKey = try await DevicePrivateKey.generate(.ed25519, using: backend)
    let identity = try await TestIdentity(
      .data([1]), identityKey: identityKey, deviceKey: deviceKey, using: backend)
    let proof = try await identity.prove(ChecksumStatement(label: "alpha"))

    #expect(proof.checksum == proof.record.checksum)
    #expect(proof.checksum == proof.record.signedMessage.checksum)
    #expect(genericProofChecksum(proof) == proof.record.signedMessage.checksum)
    #expect(genericProofChecksum(proof.record) == proof.record.signedMessage.checksum)

    let extendedBytes = try withExtensions(
      proof.encoding, requiredKeys: 0..<2,
      integerKey: 2, integerValue: .text("proof-ext-1"),
      application: extApp, applicationValue: .unsigned(1))
    let extendedRecord = try ProofRecord(encoding: extendedBytes)
    let extendedStatement = try StatementProof<ChecksumStatement>(encoding: extendedBytes)
    #expect(extendedRecord.encoding != proof.encoding)
    #expect(extendedRecord.checksum == proof.checksum)
    #expect(extendedStatement.checksum == proof.checksum)
    try await extendedStatement.verify(against: identity.profile, using: backend)

    let modifiedBytes = try withExtensions(
      extendedBytes, requiredKeys: 0..<2,
      integerKey: 2, integerValue: .text("proof-ext-2"),
      application: extApp, applicationValue: .unsigned(2))
    let modifiedRecord = try ProofRecord(encoding: modifiedBytes)
    let modifiedStatement = try StatementProof<ChecksumStatement>(encoding: modifiedBytes)
    #expect(modifiedRecord.encoding != extendedRecord.encoding)
    #expect(modifiedRecord.checksum == proof.checksum)
    #expect(modifiedStatement.checksum == proof.checksum)

    let alteredSigBytes = try flippingSignatureByte(in: proof.encoding)
    let alteredSigRecord = try ProofRecord(encoding: alteredSigBytes)
    let alteredSigStatement = try StatementProof<ChecksumStatement>(encoding: alteredSigBytes)
    #expect(alteredSigRecord.checksum != proof.checksum)
    #expect(alteredSigStatement.checksum != proof.checksum)

    let otherProof = try await identity.prove(ChecksumStatement(label: "beta"))
    #expect(otherProof.checksum != proof.checksum)

    // Inner signed Diem extension key inside Diem/proof message changes checksum.
    let innerExtMessage = CBOR.record([
      ProofRecord.cborKeyTag: .text("Diem/proof"),
      ProofRecord.cborKeyVersion: .unsigned(4),
      ProofRecord.cborKeyIdentityID: .bytes(identity.id.bytes),
      ProofRecord.cborKeyDeviceID: .bytes(deviceKey.publicKey.id.bytes),
      4: .text("signed-future"),
    ], applications: [.test: .text("alpha")]).encoded
    let innerExtProof = try ProofRecord(
      await SignedMessage(signing: innerExtMessage, with: deviceKey.key))
    #expect(innerExtProof.checksum != proof.checksum)
  }

  @Test func sealedIdentitySeedChecksumIgnoresOuterExtensionsAndDetectsCoreChanges() async throws {
    let extApp = try ApplicationID("org.example.ext")
    let seed = try IdentitySeed.generate(using: backend)
    let identity = try await seed.identityKey(.ed25519, using: backend).publicKey
    let recipient = try await backend.makeEncryptionKey(.p256)
    let sealed = try await seed.sealed(to: recipient.publicKey, identity: identity, using: backend)
    #expect(sealed.checksum == Digest(hashing: sealed.coreEncoding))

    let extended = try SealedIdentitySeed(encoding: withExtensions(
      sealed.encoding, requiredKeys: 0..<6,
      integerKey: 6, integerValue: .text("seed-ext-1"),
      application: extApp, applicationValue: .unsigned(1)))
    #expect(extended.encoding != sealed.encoding)
    #expect(extended.checksum == sealed.checksum)
    #expect(try await extended.open(with: recipient, using: backend).entropy == seed.entropy)

    let modified = try SealedIdentitySeed(encoding: withExtensions(
      extended.encoding, requiredKeys: 0..<6,
      integerKey: 6, integerValue: .text("seed-ext-2"),
      application: extApp, applicationValue: .unsigned(2)))
    #expect(modified.encoding != extended.encoding)
    #expect(modified.checksum == sealed.checksum)

    var alteredCiphertext = try CBOR(decoding: sealed.encoding).recordValue(requiredKeys: 0..<6)
    var ciphertext = sealed.box.ciphertext
    ciphertext[0] ^= 1
    alteredCiphertext[SealedIdentitySeed.cborKeyCiphertext] = .bytes(ciphertext)
    #expect(try SealedIdentitySeed(encoding: alteredCiphertext.value.encoded).checksum != sealed.checksum)

    var alteredEncap = try CBOR(decoding: sealed.encoding).recordValue(requiredKeys: 0..<6)
    var encap = sealed.box.encapsulatedKey
    encap[0] ^= 1
    alteredEncap[SealedIdentitySeed.cborKeyEncapsulatedKey] = .bytes(encap)
    #expect(try SealedIdentitySeed(encoding: alteredEncap.value.encoded).checksum != sealed.checksum)

    let otherRecipient = try await backend.makeEncryptionKey(.p256)
    var alteredRecipient = try CBOR(decoding: sealed.encoding).recordValue(requiredKeys: 0..<6)
    alteredRecipient[SealedIdentitySeed.cborKeyRecipient] = .bytes(otherRecipient.publicKey.encoding)
    #expect(try SealedIdentitySeed(encoding: alteredRecipient.value.encoded).checksum != sealed.checksum)

    let otherIdentity = try await IdentityPrivateKey.generate(.ed25519, using: backend).publicKey
    var alteredIdentity = try CBOR(decoding: sealed.encoding).recordValue(requiredKeys: 0..<6)
    alteredIdentity[SealedIdentitySeed.cborKeyIdentityKey] = .bytes(otherIdentity.key.encoding)
    #expect(try SealedIdentitySeed(encoding: alteredIdentity.value.encoded).checksum != sealed.checksum)
  }
}
