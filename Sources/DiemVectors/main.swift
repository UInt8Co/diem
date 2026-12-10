import Diem
import DiemSwiftCrypto
import Foundation

/// Swift Crypto at a fixed time, so the fixture's validity periods are stable.
struct FixedTime: CryptoBackend {
  let base = SwiftCryptoBackend()
  let now: UInt64
  func randomBytes(count: Int) -> [UInt8] { base.randomBytes(count: count) }
  func makePrivateKey(
    _ algorithm: PublicKey.Algorithm, for purpose: PublicKey.Purpose, restoring raw: [UInt8]?
  ) async throws -> PrivateKey
  { try await base.makePrivateKey(algorithm, for: purpose, restoring: raw) }
  func isValidSignature(_ signature: [UInt8], for message: [UInt8], by key: PublicKey)
    async throws -> Bool
  { try await base.isValidSignature(signature, for: message, by: key) }
  func makeEncryptionKey(_ algorithm: EncryptionPublicKey.Algorithm, restoring raw: [UInt8]?)
    async throws -> EncryptionPrivateKey
  { try await base.makeEncryptionKey(algorithm, restoring: raw) }
  func seal(_ plaintext: [UInt8], to key: EncryptionPublicKey, context: [UInt8]) async throws
    -> SealedBox
  { try await base.seal(plaintext, to: key, context: context) }
}

extension [UInt8] {
  var hex: String { map { String(format: "%02x", $0) }.joined() }
}

/// The high-S twin `(r, n - s)` of a canonical raw ECDSA signature, as signers produced before
/// Diem enforced low-S. `order` is the curve order, big-endian.
func highS(_ signature: [UInt8], order: [UInt8]) -> [UInt8] {
  let size = order.count
  var twin = signature
  var borrow = 0
  for i in (0..<size).reversed() {
    let difference = Int(order[i]) - Int(signature[size + i]) - borrow
    twin[size + i] = UInt8(truncatingIfNeeded: difference)
    borrow = difference < 0 ? 1 : 0
  }
  return twin
}

let p384Order: [UInt8] = [
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
  0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
]
let p256Order: [UInt8] = [
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
]

/// Fixed secret material, so the keys in a vector file are the same on every run. A legacy or
/// P-384 key cannot be generated any more, only restored from such bytes.
func secret(_ label: UInt8, count: Int = 32) -> [UInt8] {
  (0..<count).map { UInt8(truncatingIfNeeded: Int(label) &* 31 &+ $0 &+ 1) }
}

func bytes(_ hex: String) -> [UInt8] {
  stride(from: 0, to: hex.count, by: 2).map { UInt8(hex.dropFirst($0).prefix(2), radix: 16)! }
}

func write(_ object: Any, to path: String, escapingSlashes: Bool = false) throws {
  var data = try JSONSerialization.data(
    withJSONObject: object,
    options: escapingSlashes ? [.prettyPrinted, .sortedKeys] : [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
  data.append(0x0a)
  try data.write(to: URL(fileURLWithPath: path))
}

func rootKey(_ algorithm: PublicKey.Algorithm, _ label: UInt8) async throws -> PrivateKey {
  try await backend.makePrivateKey(
    algorithm, for: .identity, restoring: secret(label, count: algorithm == .p384 ? 48 : 32))
}

func identityKey(_ algorithm: PublicKey.Algorithm, _ label: UInt8) async throws -> IdentityPrivateKey {
  try IdentityPrivateKey(await rootKey(algorithm, label))
}

let backend = FixedTime(now: 1_800_000_000)
let arguments = CommandLine.arguments

if arguments.contains("--identity-seed") {
  // Adds what Tests/Vectors/identity-seed.json lacks for each derivable algorithm: the HKDF
  // info, the derived seed and the identity key, and an X-Wing-sealed entry. The committed
  // P-256-sealed entries stay as they are: a P-256 recipient can no longer be sealed to, so
  // they are open-only cases. Entries already present are kept, so the file does not churn.
  let path = "Tests/Vectors/identity-seed.json"
  var fixture = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: path)))
    as! [String: Any]
  var result: [[String: Any]] = []
  for (index, var vector) in (fixture["vectors"] as! [[String: Any]]).enumerated() {
    let seed = try IdentitySeed(entropy: bytes(vector["entropy"] as! String))
    var contexts = vector["context"] as? [String: String] ?? [:]
    var seeds = vector["seed"] as? [String: String] ?? [:]
    var identityKeys = vector["identityKey"] as? [String: String] ?? [:]
    var entries = vector["xwingSealed"] as? [[String: String]] ?? []
    for algorithm: PublicKey.Algorithm in [.ed25519, .mlDSA65, .mlDSA87] {
      let code = String(algorithm.rawValue)
      let key = try await seed.identityKey(algorithm, using: backend)
      if contexts[code] == nil {
        // Written out here rather than taken from IdentitySeed, so the file restates the
        // CDDL's identity-seed-info independently.
        contexts[code] = CBOR.record([0: .text("Diem/identity-seed"), 1: .unsigned(1),
          2: .unsigned(PublicKey.Purpose.identity.rawValue), 3: .unsigned(algorithm.rawValue)]).encoded.hex
        // A software identity key's secret is the derived seed itself.
        seeds[code] = key.rawRepresentation!.hex
        identityKeys[code] = key.publicKey.key.encoding.hex
      }
      if !entries.contains(where: { $0["algorithm"] == code }) {
        // Recipient labels: 100 + 2 * index + 1 for the Ed25519 and ML-DSA-65 entries, as
        // committed; 120 + index for ML-DSA-87.
        let label = algorithm == .mlDSA87 ? 120 + index : 100 + index * 2 + Int(algorithm.rawValue % 2)
        let recipientSeed = secret(UInt8(label))
        let recipient = try await backend.makeEncryptionKey(.xWing, restoring: recipientSeed)
        let box = try await seed.sealed(to: recipient.publicKey, identity: key.publicKey, using: backend)
        entries.append([
          "algorithm": String(algorithm.rawValue),
          "encoding": box.encoding.hex,
          "context": CBOR.record([0: .text("Diem/sealed-identity-seed"), 1: .unsigned(1),
            2: .bytes(key.publicKey.key.encoding), 3: .bytes(recipient.publicKey.encoding)]).encoded.hex,
          "encapsulatedKey": box.box.encapsulatedKey.hex, "ciphertext": box.box.ciphertext.hex,
          "recipientPublicKey": recipient.publicKey.rawRepresentation.hex,
          "recipientSeed": recipientSeed.hex,
        ])
      }
    }
    vector["context"] = contexts
    vector["seed"] = seeds
    vector["identityKey"] = identityKeys
    vector["xwingSealed"] = entries
    result.append(vector)
  }
  fixture["vectors"] = result
  try write(fixture, to: path, escapingSlashes: true)
} else if arguments.contains("--p384") {
  // An ML-DSA-87 identity certifying a P-384 device, the hardware fallback. The twin has the
  // same records with high-S signatures from the device, which every policy refuses.
  let application = try ApplicationID("org.example.vectors")
  let identity384 = try await identityKey(.mlDSA87, 1)
  let deviceKey = try await DevicePrivateKey(
    backend.makePrivateKey(.p384, for: .device, restoring: secret(2, count: 48)))
  let identity = try await BasicIdentity<ProfileRecord>(
    ProfileFields(domains: [DomainName("vectors.example")],
      applications: [application: .bytes(Array("cross-language profile".utf8))]),
    identityKey: identity384, deviceKey: deviceKey, using: backend)
  let profile = identity.profile
  let proof = try await identity.prove(.bytes(Array("cross-language proof".utf8)), for: application)
  let content = profile.signedContent
  let contentTwin = SignedMessage(
    message: content.message, signature: highS(content.signature, order: p384Order))
  let proofTwin = SignedMessage(
    message: proof.signedMessage.message,
    signature: highS(proof.signedMessage.signature, order: p384Order))
  let twinProfile = CBOR.record([
    ProfileRecord.cborKeyTag: .text("Diem/profile"), ProfileRecord.cborKeyVersion: .unsigned(5),
    ProfileRecord.cborKeyIdentityKey: .bytes(profile.identityKey.key.encoding),
    ProfileRecord.cborKeyDevices: .array([.bytes(profile.devices[0].signedMessage.encoding)]),
    ProfileRecord.cborKeyContent: .bytes(contentTwin.encoding),
  ]).encoded
  let vector: [String: Any] = [
    "identityAlgorithm": PublicKey.Algorithm.mlDSA87.rawValue,
    "deviceAlgorithm": PublicKey.Algorithm.p384.rawValue,
    "deviceSecret": secret(2, count: 48).hex,
    "identityKey": profile.identityKey.key.encoding.hex,
    "identityID": profile.id.bytes.hex,
    "deviceKey": deviceKey.publicKey.key.encoding.hex,
    "deviceID": deviceKey.publicKey.id.bytes.hex,
    "certificateMessage": profile.devices[0].signedMessage.message.hex,
    "certificateSignature": profile.devices[0].signedMessage.signature.hex,
    "contentMessage": content.message.hex,
    "contentSignature": content.signature.hex,
    "profile": profile.encoding.hex,
    "proofMessage": proof.signedMessage.message.hex,
    "proofSignature": proof.signedMessage.signature.hex,
    "proof": proof.encoding.hex,
    "highS": [
      "contentSignature": contentTwin.signature.hex,
      "profile": twinProfile.hex,
      "proofSignature": proofTwin.signature.hex,
      "proof": proofTwin.encoding.hex,
    ],
  ]
  // Self-check: the vector is what the library accepts, and the twin is not.
  try await profile.verify(using: backend)
  try await proof.verify(against: profile, using: backend)
  precondition(P384Signature.isCanonical(content.signature) && !P384Signature.isCanonical(contentTwin.signature))
  do {
    _ = try await ProfileRecord(verifying: twinProfile, using: backend)
    preconditionFailure("high-S profile accepted")
  } catch DiemError.invalidSignature {}
  try write(
    ["protocol": "Diem/v5", "now": backend.now, "application": application.name, "vectors": [vector]],
    to: "Tests/Vectors/p384.json")
} else if arguments.contains("--succession") {
  // Successions to an ML-DSA-87 identity from every predecessor algorithm, one derived from
  // an identity seed, and altered records every verifier refuses.
  func entry(_ name: String, _ predecessor: IdentityPrivateKey, _ successor: IdentityPrivateKey,
    secrets: [String: String]) async throws -> (IdentitySuccession, [String: Any])
  {
    let succession = try await IdentitySuccession(from: predecessor, to: successor)
    try await succession.verify(using: backend)
    return (succession, [
      "name": name, "secrets": secrets,
      "predecessorKey": predecessor.publicKey.key.encoding.hex,
      "successorKey": successor.publicKey.key.encoding.hex,
      "statement": succession.statement.hex,
      "predecessorSignature": succession.predecessorSignature.hex,
      "successorSignature": succession.successorSignature.hex,
      "record": succession.encoding.hex,
    ])
  }
  var vectors: [[String: Any]] = []
  let successor = try await identityKey(.mlDSA87, 10)
  var first: IdentitySuccession?
  for (label, algorithm) in [
    (11, PublicKey.Algorithm.ed25519), (12, .p256), (13, .p384), (14, .mlDSA65), (15, .mlDSA87),
  ] {
    let predecessor = try await identityKey(algorithm, UInt8(label))
    let (succession, vector) = try await entry(
      "\(algorithm)-to-mlDSA87", predecessor, successor,
      secrets: ["predecessor": secret(UInt8(label), count: algorithm == .p384 ? 48 : 32).hex,
        "successor": secret(10).hex])
    first = first ?? succession
    vectors.append(vector)
  }
  // The recovery-words case: the seed's legacy identity moves to its ML-DSA-87 identity.
  let seed = try IdentitySeed(entropy: secret(20))
  let legacy = try await seed.identityKey(.ed25519, using: backend)
  let (seedSuccession, derived) = try await seed.succession(of: legacy.publicKey, using: backend)
  try await seedSuccession.verify(using: backend)
  vectors.append([
    "name": "seed-ed25519-to-mlDSA87", "entropy": secret(20).hex,
    "predecessorKey": legacy.publicKey.key.encoding.hex,
    "successorKey": derived.publicKey.key.encoding.hex,
    "statement": seedSuccession.statement.hex,
    "predecessorSignature": seedSuccession.predecessorSignature.hex,
    "successorSignature": seedSuccession.successorSignature.hex,
    "record": seedSuccession.encoding.hex,
  ])

  let valid = first!
  let predecessor = try await rootKey(.ed25519, 11)
  func record(_ statement: [UInt8], _ a: [UInt8], _ b: [UInt8], extra: [UInt8]? = nil) -> [UInt8] {
    var fields: [UInt64: CBOR] = [
      IdentitySuccession.cborKeyStatement: .bytes(statement),
      IdentitySuccession.cborKeyPredecessorSignature: .bytes(a),
      IdentitySuccession.cborKeySuccessorSignature: .bytes(b),
    ]
    if let extra { fields[3] = .bytes(extra) }
    return CBOR.record(fields).encoded
  }
  func statement(tag: String = "Diem/identity-succession", _ from: PublicKey, _ to: PublicKey) -> [UInt8] {
    CBOR.record([
      IdentitySuccession.cborKeyStatementTag: .text(tag),
      IdentitySuccession.cborKeyStatementVersion: .unsigned(1),
      IdentitySuccession.cborKeyPredecessor: .bytes(from.encoding),
      IdentitySuccession.cborKeySuccessor: .bytes(to.encoding),
    ]).encoded
  }
  /// A record both keys really signed, whatever its statement says.
  func signed(_ statement: [UInt8], _ a: PrivateKey, _ b: PrivateKey) async throws -> [UInt8] {
    try await record(statement, a.signature(for: statement), b.signature(for: statement))
  }
  var flipped = valid.predecessorSignature; flipped[0] ^= 1
  var flippedSuccessor = valid.successorSignature; flippedSuccessor[0] ^= 1
  let other = try await rootKey(.mlDSA87, 30)
  let legacySuccessor = try await rootKey(.ed25519, 31)
  let newSuccessor = try await rootKey(.mlDSA87, 10)
  let padding = [UInt8](repeating: 0, count: IdentitySuccession.maximumBytes)
  let invalid: [(String, [UInt8])] = [
    ("predecessor-signature-altered", record(valid.statement, flipped, valid.successorSignature)),
    ("successor-signature-altered", record(valid.statement, valid.predecessorSignature, flippedSuccessor)),
    ("signatures-swapped", record(valid.statement, valid.successorSignature, valid.predecessorSignature)),
    ("signature-by-another-key",
      try await record(valid.statement, valid.predecessorSignature, other.signature(for: valid.statement))),
    ("same-key", try await signed(statement(newSuccessor.publicKey, newSuccessor.publicKey), newSuccessor, newSuccessor)),
    ("legacy-successor",
      try await signed(statement(predecessor.publicKey, legacySuccessor.publicKey), predecessor, legacySuccessor)),
    ("device-statement-tag",
      try await signed(statement(tag: "Diem/device", predecessor.publicKey, newSuccessor.publicKey), predecessor, newSuccessor)),
    ("statement-version",
      try await signed(CBOR.record([
        IdentitySuccession.cborKeyStatementTag: .text("Diem/identity-succession"),
        IdentitySuccession.cborKeyStatementVersion: .unsigned(2),
        IdentitySuccession.cborKeyPredecessor: .bytes(predecessor.publicKey.encoding),
        IdentitySuccession.cborKeySuccessor: .bytes(newSuccessor.publicKey.encoding),
      ]).encoded, predecessor, newSuccessor)),
    ("oversize", record(valid.statement, valid.predecessorSignature, valid.successorSignature, extra: padding)),
  ]
  for (name, encoding) in invalid {
    do {
      _ = try await IdentitySuccession(verifying: encoding, using: backend)
      preconditionFailure("\(name) was accepted")
    } catch is DiemError {}
  }
  try write(
    ["protocol": "Diem/identity-succession/1", "now": backend.now, "maximumBytes": IdentitySuccession.maximumBytes,
      "vectors": vectors, "invalid": invalid.map { ["name": $0.0, "record": $0.1.hex] }],
    to: "Tests/Vectors/identity-succession.json")
} else {
  // Tests/Vectors/diem-v5.json is frozen: it holds the only legacy-signed records, which can
  // no longer be generated.
  FileHandle.standardError.write(Data("usage: diem-vectors --p384 | --succession | --identity-seed\n".utf8))
  exit(2)
}
