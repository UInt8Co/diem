import Diem
import DiemTesting
import Foundation
import Testing

/// Contract tests use public records and independently assembled hostile plaintexts.
@Suite struct DeviceLinkTests {
  let backend = TestBackend()
  let domain = try! DomainName("link.example")
  let secret = [UInt8](0..<32)
  let seed = try! IdentitySeed(entropy: Array(repeating: 8, count: 32))
  let accept: (ProfileRecord, DeviceLinkGrant) throws -> Void = { _, _ in }

  func identity(seed: IdentitySeed? = nil, lifetime: UInt64 = ProfileRecord.defaultLifetime)
    async throws -> TestIdentity
  {
    try await TestIdentity(ProfileFields(domains: [domain], applications: [.test: .bytes([1])]),
      identityKey: (seed ?? self.seed).identityKey(.ed25519, using: backend),
      deviceKey: .restored(.ed25519, using: backend), profileLifetime: lifetime, using: backend)
  }

  func request(
    label: String = "Desktop",
    verifies: [PublicKey.Algorithm] = [.ed25519],
    device: DevicePrivateKey? = nil
  ) async throws -> (DeviceLinkRequest, EncryptionPrivateKey) {
    let recipient = try await DeviceLinkRequest.makeRecipientKey(using: backend)
    var key = device
    if key == nil { key = try await DevicePrivateKey.restored(.ed25519, using: backend) }
    return (try DeviceLinkRequest(device: key!.publicKey,
      recipient: recipient.publicKey, label: label, verifies: verifies), recipient)
  }

  func code(_ request: DeviceLinkRequest) throws -> DeviceLinkCode {
    try DeviceLinkCode(requestDigest: request.digest, secret: secret)
  }

  func replacing(_ bytes: [UInt8], _ key: UInt64, _ value: CBOR?) throws -> [UInt8] {
    var record = try CBOR(decoding: bytes).recordValue(requiredKeys: 0..<0)
    record[key] = value
    return record.value.encoded
  }

  func context(_ code: DeviceLinkCode) -> [UInt8] {
    CBOR.record([0: .text("Diem/device-link-context"), 1: .unsigned(2),
      2: .bytes(code.requestDigest.bytes), 3: .bytes(code.secret)]).encoded
  }

  func plaintext(_ profile: ProfileRecord, domain: DomainName? = nil, seed: SealedIdentitySeed? = nil,
    applications: [ApplicationID: CBOR] = [:]
  ) -> [UInt8] {
    var fields: [UInt64: CBOR] = [0: .text("Diem/device-link-grant"), 1: .unsigned(2),
      2: .bytes(profile.encoding), 3: .text((domain ?? self.domain).name)]
    if let seed { fields[4] = .bytes(seed.encoding) }
    return CBOR.record(fields, applications: applications).encoded
  }

  // Bypasses the grant and seal constructors: open must defend itself.
  func rawResponse(_ plaintext: [UInt8], request: DeviceLinkRequest, code: DeviceLinkCode,
    recipient: EncryptionPublicKey? = nil) async throws -> [UInt8]
  {
    let box = try await backend.seal(plaintext, to: recipient ?? request.recipient, context: context(code))
    return CBOR.record([0: .bytes(box.encapsulatedKey), 1: .bytes(box.ciphertext)]).encoded
  }

  func open(_ response: [UInt8], _ recipient: EncryptionPrivateKey, _ request: DeviceLinkRequest,
    code: DeviceLinkCode, at time: UInt64? = nil,
    accept: (ProfileRecord, DeviceLinkGrant) throws -> Void = { _, _ in }
  ) async throws -> DeviceLinkResponse.Opened<ProfileRecord> {
    try await DeviceLinkResponse.open(response, as: ProfileRecord.self, recipientKey: recipient,
      request: request, code: code, at: time, using: backend, accept: accept)
  }

  /// The fixed vector's X-Wing recipient key ID, request digest and QR parameter.
  static let xWingRecipientID = "e774b1c7d5b1325c7e2f79f2f30b9f0c22394657e2c3ace48b389d7463fa1181"
  static let requestDigest = "650b1a41e9e01cb12efd0573e958bd70b472499e78bf52a740324e3b8a554d96"
  static let codeParameter =
    "pAB1RGllbS9kZXZpY2UtbGluay1jb2RlAQICWCBlCxpB6eAcsS79BXPpWL1wtHJJnni_UqdAMk47ilVNlgNYIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"

  @Test func fixedCanonicalEncodingVectors() async throws {
    func hex(_ text: String) -> [UInt8] {
      let characters = Array(text)
      return stride(from: 0, to: characters.count, by: 2).map {
        UInt8(String(characters[$0...($0 + 1)]), radix: 16)!
      }
    }
    // Ed25519 seed 07 x 32, X-Wing seed 01 x 32, v2 records, 32-byte secret 00…1f; the
    // records are assembled independently around the X-Wing public key.
    let device = try DevicePrivateKey(await backend.makePrivateKey(.ed25519, for: .device,
      restoring: Array(repeating: 7, count: 32)))
    let recipient = try await backend.makeEncryptionKey(.xWing, restoring: Array(repeating: 1, count: 32))
    #expect(recipient.publicKey.id.description == Self.xWingRecipientID)
    let expectedRequest = hex("a60078184469656d2f6465766963652d6c696e6b2d726571756573740102025834a500684469656d2f6b6579010302020301045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c035904d5a500684469656d2f6b65790103020303060459")
      + [0x04, 0xc0] + recipient.publicKey.rawRepresentation
      + hex("046f496e7465726f70206465736b746f70058101")
    let request = try DeviceLinkRequest(device: device.publicKey, recipient: recipient.publicKey,
      label: "Interop desktop", verifies: [.ed25519])
    let code = try code(request)
    let binding = hex("0102025820") + request.digest.bytes + hex("035820") + Array(0..<32)
    let expectedCode = hex("a400754469656d2f6465766963652d6c696e6b2d636f6465") + binding
    let expectedContext = hex("a40078184469656d2f6465766963652d6c696e6b2d636f6e74657874") + binding
    #expect(request.encoding == expectedRequest)
    #expect(request.digest.description == Self.requestDigest)
    #expect(code.encoding == expectedCode)
    #expect(code.parameter == Self.codeParameter)
    #expect(DeviceLinkContext(code: code).encoding == expectedContext)
    #expect(try DeviceLinkRequest(encoding: expectedRequest).encoding == expectedRequest)
    #expect(try DeviceLinkCode(encoding: expectedCode).encoding == expectedCode)
    #expect(try DeviceLinkContext(encoding: expectedContext).encoding == expectedContext)

    // A grant of the committed Ed25519 profile vector, with one application field.
    struct Fixture: Decodable { struct Vector: Decodable { let algorithm: UInt64; let profile: String }; let vectors: [Vector] }
    let url = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../Vectors/diem-v5.json")
    let fixture = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: url))
    let profile = hex(try #require(fixture.vectors.first { $0.algorithm == 1 }).profile)
    let grant = try DeviceLinkGrant(profile: profile, domain: DomainName("vectors.example"),
      applications: [.test: .bytes([1])])
    let expectedGrant = hex("a50076") + Array("Diem/device-link-grant".utf8) + hex("01020259")
      + [UInt8(profile.count >> 8), UInt8(profile.count & 0xff)] + profile
      + hex("036f") + Array("vectors.example".utf8) + hex("70") + Array("org.example.test".utf8) + hex("4101")
    #expect(grant.encoding == expectedGrant)
    #expect(try DeviceLinkGrant(encoding: expectedGrant) == grant)
  }

  @Test func recordsBoundTheirFieldsAndRetainUnknownOnes() async throws {
    let (request, _) = try await request()
    let code = try code(request)
    let alice = try await identity()
    let encodings = [request.encoding, code.encoding, context(code), plaintext(alice.profile)]
    let decoders: [([UInt8]) throws -> [UInt8]] = [
      { try DeviceLinkRequest(encoding: $0).encoding }, { try DeviceLinkCode(encoding: $0).encoding },
      { try DeviceLinkContext(encoding: $0).encoding }, { try DeviceLinkGrant(encoding: $0).encoding },
    ]
    for (bytes, decode) in zip(encodings, decoders) {
      let extended = try replacing(bytes, 99, .text("future"))
      #expect(try decode(extended) == extended)
      for (key, value): (UInt64, CBOR?) in [(0, .unsigned(17)), (1, .unsigned(1)), (1, .unsigned(3)), (0, nil), (2, nil), (3, nil)] {
        #expect(throws: DiemError.invalidDeviceLink) { try decode(replacing(bytes, key, value)) }
      }
    }
    for label in ["", String(repeating: "é", count: 33)] {
      await #expect(throws: DiemError.invalidDeviceLink) { try await self.request(label: label) }
    }
    for algorithms: [PublicKey.Algorithm] in [[], [.ed25519, .ed25519]] {
      await #expect(throws: DiemError.invalidDeviceLink) { try await self.request(verifies: algorithms) }
    }
    let x25519 = try await backend.restoredEncryptionKey(.x25519)
    #expect(throws: DiemError.unsupportedAlgorithm) {
      try DeviceLinkRequest(device: request.device, recipient: x25519.publicKey, label: "x", verifies: [.ed25519])
    }
    // Unknown fields count towards the request bound and its digest.
    let overhead = try replacing(request.encoding, 99, .bytes(Array(repeating: 0, count: 2500))).count - 2500
    _ = try DeviceLinkRequest(encoding: replacing(request.encoding, 99, .bytes(Array(repeating: 0, count: 4096 - overhead))))
    #expect(throws: DiemError.invalidDeviceLink) {
      try DeviceLinkRequest(encoding: replacing(request.encoding, 99, .bytes(Array(repeating: 0, count: 4097 - overhead))))
    }
    #expect(!code.matches(try replacing(request.encoding, 99, .unsigned(1))))
  }

  @Test func codeParameterIsStrictBase64URL() async throws {
    let (request, _) = try await request()
    let code = try code(request)
    #expect(try DeviceLinkCode(parameter: code.parameter) == code)
    #expect(code.matches(request.encoding))
    let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    // Add a 2-byte extension field so encoding.count % 3 != 0 and the final base64url char has pad bits.
    let paddedBytes = try replacing(code.encoding, 9, .unsigned(1))
    #expect(paddedBytes.count % 3 != 0)
    let paddedParam = Base64URL.encode(paddedBytes)
    let last = alphabet.firstIndex(of: paddedParam.last!)!
    let nonzeroPadBits = String(paddedParam.dropLast()) + String(alphabet[last ^ 1])
    for malformed in ["", code.parameter + "=", " " + code.parameter, "+" + code.parameter, nonzeroPadBits,
      String(repeating: "A", count: 5463)] {
      #expect(throws: DiemError.invalidDeviceLink) { try DeviceLinkCode(parameter: malformed) }
    }
    for count in [16, 31, 33] {
      #expect(throws: DiemError.invalidDeviceLink) {
        try DeviceLinkCode(requestDigest: request.digest, secret: Array(repeating: 0, count: count))
      }
      #expect(throws: DiemError.invalidDeviceLink) {
        try DeviceLinkContext(requestDigest: request.digest, secret: Array(repeating: 0, count: count))
      }
    }
  }

  @Test func grantsRoundTripWithAndWithoutCustody() async throws {
    let (request, recipient) = try await request()
    let code = try code(request)
    var alice = try await identity()
    try await alice.add(request.device)
    let other = try ApplicationID("org.example.other")
    for transfer in [false, true] {
      let sealed = try await transfer ? seed.sealed(to: request.recipient, identity: alice.profile.identityKey, using: backend) : nil
      let applications: [ApplicationID: CBOR] = transfer ? [other: .bytes([0, 255])] : [:]
      let grant = try DeviceLinkGrant(profile: alice.profile, domain: domain, seed: sealed, applications: applications)
      #expect(grant.encoding == plaintext(alice.profile, seed: sealed, applications: applications))
      let response = try await DeviceLinkResponse.seal(grant, as: ProfileRecord.self, for: request,
        code: code, using: backend, accept: accept)
      var accepted: (ProfileRecord, DeviceLinkGrant)?
      let opened = try await open(response, recipient, request, code: code) { accepted = ($0, $1) }
      #expect(opened.profile == alice.profile && accepted?.0 == alice.profile && accepted?.1 == grant)
      #expect(opened.grant.profile == alice.profile.encoding)
      #expect(opened.grant.applications == applications)
      #expect(opened.seed?.entropy == (transfer ? seed.entropy : nil))
      // An independently built context also opens.
      _ = try await open(rawResponse(grant.encoding, request: request, code: code), recipient, request, code: code)
    }
  }

  @Test func recipientKeyIsXWingWithoutALegacyFallback() async throws {
    struct P256OnlyBackend: CryptoBackend {
      let base: TestBackend
      var now: UInt64 { base.now }
      func randomBytes(count: Int) -> [UInt8] { base.randomBytes(count: count) }
      func makePrivateKey(_ algorithm: PublicKey.Algorithm, for purpose: PublicKey.Purpose, restoring raw: [UInt8]?) async throws -> PrivateKey {
        try await base.makePrivateKey(algorithm, for: purpose, restoring: raw)
      }
      func isValidSignature(_ signature: [UInt8], for message: [UInt8], by key: PublicKey) async throws -> Bool {
        try await base.isValidSignature(signature, for: message, by: key)
      }
      func makeEncryptionKey(_ algorithm: EncryptionPublicKey.Algorithm, restoring raw: [UInt8]?) async throws -> EncryptionPrivateKey {
        guard algorithm == .p256 else { throw DiemError.unsupportedAlgorithm }
        return try await base.makeEncryptionKey(algorithm, restoring: raw)
      }
      func seal(_ plaintext: [UInt8], to key: EncryptionPublicKey, context: [UInt8]) async throws -> SealedBox {
        guard key.algorithm == .p256 else { throw DiemError.unsupportedAlgorithm }
        return try await base.seal(plaintext, to: key, context: context)
      }
    }
    let preferred = try await DeviceLinkRequest.makeRecipientKey(using: backend)
    #expect(preferred.publicKey.algorithm == .xWing)
    await #expect(throws: DiemError.unsupportedAlgorithm) {
      try await DeviceLinkRequest.makeRecipientKey(using: P256OnlyBackend(base: backend))
    }
    // Generated code always carries a 32-byte secret.
    let device = try await DevicePrivateKey.restored(.ed25519, using: backend).publicKey
    let req = try DeviceLinkRequest(device: device, recipient: preferred.publicKey, label: "PQ", verifies: [.ed25519])
    let generatedCode = try DeviceLinkCode(request: req, using: backend)
    #expect(generatedCode.secret.count == 32)
  }

  @Test func openingRejectsWrongBindingsAndTampering() async throws {
    let (request, recipient) = try await request()
    let code = try code(request)
    var alice = try await identity()
    try await alice.add(request.device)
    let grant = plaintext(alice.profile)
    let response = try await rawResponse(grant, request: request, code: code)
    var tampered = response
    tampered[tampered.count - 1] ^= 1
    let other = try await backend.makeEncryptionKey(.xWing)
    let wrongSecret = try DeviceLinkCode(requestDigest: request.digest, secret: Array(repeating: 99, count: 32))
    let wrongDigest = try DeviceLinkCode(requestDigest: Digest(hashing: [1]), secret: secret)
    await #expect(throws: (any Error).self) { try await open(response, recipient, request, code: wrongSecret) }
    await #expect(throws: DiemError.invalidDeviceLink) { try await open(response, recipient, request, code: wrongDigest) }
    await #expect(throws: (any Error).self) { try await open(tampered, recipient, request, code: code) }
    await #expect(throws: DiemError.identityMismatch) { try await open(response, other, request, code: code) }
    let toOther = try await rawResponse(grant, request: request, code: code, recipient: other.publicKey)
    await #expect(throws: (any Error).self) { try await open(toOther, recipient, request, code: code) }
    // The encapsulated key is exactly X-Wing's 1,120 bytes; a P-256 one is refused.
    let p256Enc = try replacing(response, 0, .bytes([4] + Array(repeating: 1, count: 64)))
    await #expect(throws: DiemError.invalidEncoding) { try await open(p256Enc, recipient, request, code: code) }
    // The application's check runs on the verified profile and grant and can refuse it.
    await #expect(throws: DiemError.deviceNotListed) {
      try await open(response, recipient, request, code: code) { _, _ in throw DiemError.deviceNotListed }
    }
    await #expect(throws: DiemError.invalidDeviceLink) {
      try await DeviceLinkResponse.seal(DeviceLinkGrant(encoding: grant), as: ProfileRecord.self,
        for: request, code: wrongDigest, using: backend, accept: accept)
    }
  }

  @Test func acceptanceSeesTheGrantBeforeTheSeedOpens() async throws {
    final class Opens: @unchecked Sendable { var count = 0 }
    let (request, recipient) = try await request()
    let opens = Opens()
    let counting = EncryptionPrivateKey(publicKey: recipient.publicKey, protection: recipient.protection,
      rawRepresentation: nil) { box, context in
        opens.count += 1
        return try await recipient.open(box, context: context)
      }
    let code = try code(request)
    var alice = try await identity()
    try await alice.add(request.device)
    let sealed = try await seed.sealed(to: request.recipient, identity: alice.profile.identityKey, using: backend)
    let grant = try DeviceLinkGrant(profile: alice.profile, domain: domain, seed: sealed,
      applications: [.test: .bytes([7])])
    let response = try await DeviceLinkResponse.seal(grant, as: ProfileRecord.self, for: request,
      code: code, using: backend) { _, sealing in
        #expect(sealing == grant)
      }
    // A refusal based on the grant's fields leaves the sealed seed unopened.
    await #expect(throws: DiemError.invalidDeviceLink) {
      try await open(response, counting, request, code: code) { _, grant in
        #expect(grant.seed == sealed && grant.applications[.test] == .bytes([7]))
        throw DiemError.invalidDeviceLink
      }
    }
    #expect(opens.count == 1)
    _ = try await open(response, counting, request, code: code)
    #expect(opens.count == 3)
  }

  @Test func openingRejectsGrantsThatDoNotAuthorizeTheDevice() async throws {
    let (request, recipient) = try await request()
    let code = try code(request)
    var alice = try await identity()
    let beforeAdding = alice.profile
    try await alice.add(request.device)
    let certified = alice.profile
    let removed = try await alice.remove(request.device.id)
    // A relay cannot resurrect an old certificate by appending it to the new generation.
    var envelope = try CBOR(decoding: removed.encoding).recordValue(requiredKeys: 0..<5)
    let stale = try #require(certified.devices.first { $0.device == request.device })
    envelope[3] = .array(removed.devices.map { .bytes($0.encoding) } + [.bytes(stale.encoding)])
    let staleCertificate = try replacing(plaintext(removed), 2, .bytes(envelope.value.encoded))
    var shortLived = try await identity(lifetime: 60)
    try await shortLived.add(request.device)
    let foreignSeed = try IdentitySeed.generate(using: backend)
    let stranger = try await identity(seed: foreignSeed)
    let foreignKey = try await foreignSeed.sealed(to: request.recipient, identity: stranger.profile.identityKey, using: backend)
    let otherRecipient = try await backend.makeEncryptionKey()
    let misaddressed = try await seed.sealed(to: otherRecipient.publicKey, identity: certified.identityKey, using: backend)
    let cases: [(String, [UInt8], UInt64)] = [
      ("before adding", plaintext(beforeAdding), backend.now),
      ("removed device", plaintext(removed), backend.now),
      ("old certificate in new generation", staleCertificate, backend.now),
      ("unlisted domain", plaintext(certified, domain: try DomainName("evil.example")), backend.now),
      ("expired profile", plaintext(shortLived.profile), shortLived.profile.validity.expiresAt),
      ("not yet valid", plaintext(certified), certified.validity.notBefore - 1),
      ("seed of another identity", plaintext(certified, seed: foreignKey), backend.now),
      ("seed sealed to another recipient", plaintext(certified, seed: misaddressed), backend.now),
    ]
    for (name, plain, time) in cases {
      let response = try await rawResponse(plain, request: request, code: code)
      await #expect(throws: (any Error).self, Comment(rawValue: name)) {
        try await open(response, recipient, request, code: code, at: time)
      }
    }
  }

  @Test func sizeBoundsAndAlgorithmCompatibility() async throws {
    let (request, recipient) = try await request()
    let code = try code(request)
    var alice = try await identity()
    try await alice.add(request.device)
    let plain = plaintext(alice.profile)
    // The largest grant seals within the response bound; one byte more is refused.
    let overhead = try replacing(plain, 99, .bytes(Array(repeating: 0, count: 200_000))).count - 200_000
    for size in [DeviceLinkGrant.maximumBytes, DeviceLinkGrant.maximumBytes + 1] {
      let padded = try replacing(plain, 99, .bytes(Array(repeating: 0, count: size - overhead)))
      #expect(padded.count == size)
      let response = try await rawResponse(padded, request: request, code: code)
      #expect(response.count <= DeviceLinkResponse.maximumBytes)
      if size == DeviceLinkGrant.maximumBytes {
        _ = try await open(response, recipient, request, code: code)
      } else {
        await #expect(throws: DiemError.invalidDeviceLink) { try await open(response, recipient, request, code: code) }
      }
    }
    let oversized = CBOR.record([0: .bytes(Array(repeating: 1, count: 1120)),
      1: .bytes(Array(repeating: 0, count: DeviceLinkResponse.maximumBytes))]).encoded
    await #expect(throws: DiemError.invalidDeviceLink) { try await open(oversized, recipient, request, code: code) }
    let edIdentity = try await IdentityPrivateKey.restored(.ed25519, using: backend)
    let p256Device = try await DevicePrivateKey.restored(.p256, using: backend)
    let edDevice = try await DevicePrivateKey.restored(.ed25519, using: backend)
    try request.requireCompatible(identityKey: edIdentity.publicKey, device: edDevice.publicKey)
    #expect(throws: DiemError.unsupportedAlgorithm) {
      try request.requireCompatible(identityKey: edIdentity.publicKey, device: p256Device.publicKey)
    }
  }

  @Test func recipientsAreXWingOnly() async throws {
    let (request, _) = try await request()
    for algorithm in EncryptionPublicKey.Algorithm.allCases where algorithm != .xWing {
      let legacy = try await backend.restoredEncryptionKey(algorithm).publicKey
      #expect(!DeviceLinkRequest.supportsRecipient(algorithm))
      #expect(throws: DiemError.unsupportedAlgorithm) {
        try DeviceLinkRequest(device: request.device, recipient: legacy, label: "Legacy", verifies: [.ed25519])
      }
      #expect(throws: DiemError.unsupportedAlgorithm) {
        try DeviceLinkRequest(encoding: replacing(request.encoding, 3, .bytes(legacy.encoding)))
      }
    }
  }

  @Test func anMLDSADeviceRequestFitsTheBound() async throws {
    let label = String(repeating: "a", count: 64)
    let (request, _) = try await request(label: label, verifies: [.mlDSA65, .p384, .mlDSA87, .ed25519, .p256],
      device: .generate(using: backend))
    #expect(request.encoding.count < DeviceLinkRequest.maximumBytes)
    #expect(try DeviceLinkRequest(encoding: request.encoding) == request)
  }

  @Test func aTwelveDeviceMLDSAGrantWithASeedSealsAndOpens() async throws {
    let (request, recipient) = try await request(verifies: [.mlDSA65, .mlDSA87], device: .generate(using: backend))
    let code = try code(request)
    var owner = try await TestIdentity(ProfileFields(domains: [domain], applications: [.test: .bytes([1])]),
      identityKey: seed.identityKey(.mlDSA87, using: backend), deviceKey: .generate(using: backend),
      using: backend)
    for _ in 0..<10 { try await owner.add(DevicePrivateKey.generate(using: backend).publicKey) }
    try await owner.add(request.device)
    #expect(owner.profile.devices.count == 12)
    let sealed = try await seed.sealed(to: request.recipient, identity: owner.profile.identityKey, using: backend)
    let grant = try DeviceLinkGrant(profile: owner.profile, domain: domain, seed: sealed)
    #expect(grant.encoding.count > 65_536)
    let response = try await DeviceLinkResponse.seal(grant, as: ProfileRecord.self, for: request,
      code: code, using: backend, accept: accept)
    let opened = try await open(response, recipient, request, code: code)
    #expect(opened.profile == owner.profile && opened.seed?.entropy == seed.entropy)
  }

  @Test func aLegacyIdentityLinksAnMLDSADevice() async throws {
    let (request, recipient) = try await request(verifies: [.mlDSA65, .ed25519, .p256],
      device: .generate(using: backend))
    let code = try code(request)
    var owner = try await TestIdentity(ProfileFields(domains: [domain], applications: [.test: .bytes([1])]),
      identityKey: seed.identityKey(.ed25519, using: backend), deviceKey: .restored(.p256, using: backend),
      using: backend)
    try await owner.add(request.device)
    let sealed = try await seed.sealed(to: request.recipient, identity: owner.profile.identityKey, using: backend)
    let response = try await DeviceLinkResponse.seal(
      DeviceLinkGrant(profile: owner.profile, domain: domain, seed: sealed), as: ProfileRecord.self,
      for: request, code: code, using: backend, accept: accept)
    let opened = try await open(response, recipient, request, code: code)
    #expect(opened.profile.signer.key.algorithm == .p256 && opened.seed?.entropy == seed.entropy)
  }
}
