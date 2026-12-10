/// A statement, signed by both identity keys, that ``successor`` replaces ``predecessor``.
///
/// The record proves only that both keys signed the same statement. It cannot prove that
/// they belong to one holder or share an ``IdentitySeed``, and once the predecessor's
/// algorithm is broken its signature proves nothing. It therefore carries no authority of
/// its own: the application decides who may accept it, and for which identities, whether
/// they are users, services or the application's own servers.
///
/// The envelope is a signed message with a second signature. Both keys sign the exact bytes
/// of the statement (``statement``), whose tag `Diem/identity-succession` separates it from
/// `Diem/device`, the only other message an identity key signs. Verification uses
/// ``SignaturePolicy/fresh``: both signatures are written low-S, also when stored.
public struct IdentitySuccession: Hashable, Sendable {
  /// CBOR field keys of the envelope.
  public static let cborKeyStatement: UInt64 = 0
  public static let cborKeyPredecessorSignature: UInt64 = 1
  public static let cborKeySuccessorSignature: UInt64 = 2
  /// CBOR field keys of the signed statement.
  public static let cborKeyStatementTag: UInt64 = 0
  public static let cborKeyStatementVersion: UInt64 = 1
  public static let cborKeyPredecessor: UInt64 = 2
  public static let cborKeySuccessor: UInt64 = 3

  /// The largest encoding a succession may have. Two ML-DSA-87 keys and signatures take
  /// 14,531 bytes, the largest succession of current algorithms.
  public static let maximumBytes = 16_384

  static let tag = CBOR.text("Diem/identity-succession")
  static let version: UInt64 = 1

  /// The identity key being replaced.
  public let predecessor: IdentityPublicKey
  /// The identity key that replaces it.
  public let successor: IdentityPublicKey
  /// The exact statement bytes both keys signed.
  public let statement: [UInt8]
  public let predecessorSignature: [UInt8]
  public let successorSignature: [UInt8]
  private var extensionFields = CBOR.Record()

  /// The succession from `predecessor` to `successor`, signed by both.
  ///
  /// A legacy successor (``PublicKey/Algorithm/isLegacy``) throws
  /// ``DiemError/unsupportedAlgorithm``; a successor with the predecessor's key material
  /// throws ``DiemError/identityMismatch``; a record over ``maximumBytes`` throws
  /// ``DiemError/invalidEncoding``.
  public init(from predecessor: IdentityPrivateKey, to successor: IdentityPrivateKey)
    async throws
  {
    try Self.requireSuccession(from: predecessor.publicKey, to: successor.publicKey)
    let statement = CBOR.record([
      Self.cborKeyStatementTag: Self.tag,
      Self.cborKeyStatementVersion: .unsigned(Self.version),
      Self.cborKeyPredecessor: .bytes(predecessor.publicKey.key.encoding),
      Self.cborKeySuccessor: .bytes(successor.publicKey.key.encoding),
    ]).encoded
    self.predecessor = predecessor.publicKey
    self.successor = successor.publicKey
    self.statement = statement
    predecessorSignature = try await predecessor.key.signature(for: statement)
    successorSignature = try await successor.key.signature(for: statement)
    guard encoding.count <= Self.maximumBytes else { throw DiemError.invalidEncoding }
  }

  /// Decodes a succession from its ``encoding``, checking its structure only. Anything that
  /// is not a well-formed succession of two identity keys, or is over ``maximumBytes``, is
  /// ``DiemError/invalidEncoding``. Call ``verify(using:)`` before relying on it.
  public init(encoding: [UInt8]) throws(DiemError) {
    guard encoding.count <= Self.maximumBytes else { throw .invalidEncoding }
    let envelope = try CBOR(decoding: encoding).recordValue(
      requiredKeys: Self.cborKeyStatement..<(Self.cborKeySuccessorSignature + 1))
    statement = try envelope[Self.cborKeyStatement]!.bytesValue()
    predecessorSignature = try envelope[Self.cborKeyPredecessorSignature]!.bytesValue()
    successorSignature = try envelope[Self.cborKeySuccessorSignature]!.bytesValue()
    let a = try CBOR(decoding: statement).recordValue(
      tag: Self.tag, version: Self.version,
      requiredKeys: Self.cborKeyStatementTag..<(Self.cborKeySuccessor + 1))
    do {
      predecessor = try IdentityPublicKey(PublicKey(encoding: a[Self.cborKeyPredecessor]!.bytesValue()))
      successor = try IdentityPublicKey(PublicKey(encoding: a[Self.cborKeySuccessor]!.bytesValue()))
    } catch {
      throw .invalidEncoding
    }
    extensionFields = envelope.extensions(above: Self.cborKeySuccessorSignature)
  }

  /// Decodes and verifies a succession; see ``verify(using:)``.
  public init(verifying encoding: [UInt8], using backend: some CryptoBackend) async throws {
    try self.init(encoding: encoding)
    try await verify(using: backend)
  }

  /// Verifies that the successor is not legacy, that the two keys differ, and that both
  /// signed ``statement`` (``SignaturePolicy/fresh``).
  ///
  /// Throws ``DiemError/unsupportedAlgorithm`` for a legacy successor,
  /// ``DiemError/identityMismatch`` when both are one key, and
  /// ``DiemError/invalidSignature`` when either signature does not verify. A legacy
  /// predecessor is accepted: replacing one is what the record is for. Diem applies no
  /// time rule; an application that refuses legacy predecessors from ``LegacyCutoff`` checks
  /// that itself.
  public func verify(using backend: some CryptoBackend) async throws {
    try Self.requireSuccession(from: predecessor, to: successor)
    try await SignedMessage(message: statement, signature: predecessorSignature)
      .verify(by: predecessor.key, using: backend, policy: .fresh)
    try await SignedMessage(message: statement, signature: successorSignature)
      .verify(by: successor.key, using: backend, policy: .fresh)
  }

  /// The canonical encoding, retaining unknown envelope fields of a decoded record.
  public var encoding: [UInt8] {
    CBOR.record(coreFields, retaining: extensionFields).encoded
  }

  /// The SHA-256 digest of the statement and both signatures, excluding unauthenticated
  /// envelope extension fields.
  public var checksum: Digest { Digest(hashing: CBOR.record(coreFields).encoded) }

  private var coreFields: [UInt64: CBOR] {
    [
      Self.cborKeyStatement: .bytes(statement),
      Self.cborKeyPredecessorSignature: .bytes(predecessorSignature),
      Self.cborKeySuccessorSignature: .bytes(successorSignature),
    ]
  }

  private static func requireSuccession(
    from predecessor: IdentityPublicKey, to successor: IdentityPublicKey
  ) throws(DiemError) {
    guard !successor.key.algorithm.isLegacy else { throw .unsupportedAlgorithm }
    guard predecessor.id != successor.id, !predecessor.key.hasSameMaterial(as: successor.key)
    else { throw .identityMismatch }
  }
}
