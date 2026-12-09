/// An identity seed encrypted to one encryption key, for storage or transfer.
public struct SealedIdentitySeed: Hashable, Sendable {
  /// CBOR field keys.
  public static let cborKeyTag: UInt64 = 0
  public static let cborKeyVersion: UInt64 = 1
  public static let cborKeyIdentityKey: UInt64 = 2
  public static let cborKeyRecipient: UInt64 = 3
  public static let cborKeyEncapsulatedKey: UInt64 = 4
  public static let cborKeyCiphertext: UInt64 = 5

  private var extensionFields = CBOR.Record()

  public let identityKey: IdentityPublicKey
  /// The key that can open this box.
  public let recipient: EncryptionPublicKey
  public let box: SealedBox

  /// Decodes a sealed seed from its ``encoding``.
  public init(encoding: [UInt8]) throws(DiemError) {
    let a = try CBOR(decoding: encoding).recordValue(
      tag: .text("Diem/sealed-identity-seed"), version: 1,
      requiredKeys: Self.cborKeyTag..<(Self.cborKeyCiphertext + 1))
    identityKey = try IdentityPublicKey(
      PublicKey(encoding: a[Self.cborKeyIdentityKey]!.bytesValue()))
    recipient = try EncryptionPublicKey(encoding: a[Self.cborKeyRecipient]!.bytesValue())
    box = try SealedBox(
      encapsulatedKey: a[Self.cborKeyEncapsulatedKey]!.bytesValue(),
      ciphertext: a[Self.cborKeyCiphertext]!.bytesValue())
    extensionFields = a.extensions(above: Self.cborKeyCiphertext)
  }

  /// The canonical encoding.
  public var encoding: [UInt8] {
    CBOR.record(
      [
        Self.cborKeyTag: .text("Diem/sealed-identity-seed"), Self.cborKeyVersion: .unsigned(1),
        Self.cborKeyIdentityKey: .bytes(identityKey.key.encoding),
        Self.cborKeyRecipient: .bytes(recipient.encoding),
        Self.cborKeyEncapsulatedKey: .bytes(box.encapsulatedKey),
        Self.cborKeyCiphertext: .bytes(box.ciphertext),
      ], retaining: extensionFields
    ).encoded
  }

  var coreEncoding: [UInt8] {
    CBOR.record([
      Self.cborKeyTag: .text("Diem/sealed-identity-seed"), Self.cborKeyVersion: .unsigned(1),
      Self.cborKeyIdentityKey: .bytes(identityKey.key.encoding),
      Self.cborKeyRecipient: .bytes(recipient.encoding),
      Self.cborKeyEncapsulatedKey: .bytes(box.encapsulatedKey),
      Self.cborKeyCiphertext: .bytes(box.ciphertext),
    ]).encoded
  }

  /// The SHA-256 digest of keys 0–5, excluding unauthenticated outer envelope extension
  /// fields.
  public var checksum: Digest { Digest(hashing: coreEncoding) }

  /// The identity seed, decrypted with the recipient's `key`.
  public func open(with key: EncryptionPrivateKey, using backend: some CryptoBackend) async throws
    -> IdentitySeed
  {
    guard key.publicKey == recipient else { throw DiemError.identityMismatch }
    var secret = try await key.open(
      box, context: Self.context(identityKey: identityKey, recipient: recipient))
    defer { zeroize(&secret) }
    do {
      let seed = try IdentitySeed(entropy: secret)
      _ = try await seed.identityKey(matching: identityKey, using: backend)
      return seed
    } catch {
      throw DiemError.decryptionFailed
    }
  }

  fileprivate init(identityKey: IdentityPublicKey, recipient: EncryptionPublicKey, box: SealedBox) {
    self.identityKey = identityKey
    self.recipient = recipient
    self.box = box
  }

  static func context(identityKey: IdentityPublicKey, recipient: EncryptionPublicKey)
    -> [UInt8]
  {
    CBOR.record([
      Self.cborKeyTag: .text("Diem/sealed-identity-seed"), Self.cborKeyVersion: .unsigned(1),
      Self.cborKeyIdentityKey: .bytes(identityKey.key.encoding),
      Self.cborKeyRecipient: .bytes(recipient.encoding),
    ]).encoded
  }
}

extension IdentitySeed {
  /// This seed encrypted to `recipient`, bound to its derived identity.
  ///
  /// A legacy recipient (``EncryptionPublicKey/Algorithm/isLegacy``) throws
  /// ``DiemError/unsupportedAlgorithm``; a seed already sealed to one still opens, so it
  /// can be sealed again to a current key.
  public func sealed(
    to recipient: EncryptionPublicKey, identity: IdentityPublicKey, using backend: some CryptoBackend
  ) async throws -> SealedIdentitySeed {
    guard !recipient.algorithm.isLegacy else { throw DiemError.unsupportedAlgorithm }
    _ = try await identityKey(matching: identity, using: backend)
    let context = SealedIdentitySeed.context(identityKey: identity, recipient: recipient)
    var rawEntropy = entropy
    defer { zeroize(&rawEntropy) }
    return SealedIdentitySeed(
      identityKey: identity, recipient: recipient,
      box: try await backend.seal(rawEntropy, to: recipient, context: context))
  }
}
