/// Platform cryptography and wall-clock time for Diem.
///
/// A backend creates and restores private keys, verifies signatures and seals data to
/// encryption keys. Failures throw ``DiemError``.
public protocol CryptoBackend: Sendable {
  /// The current time in seconds since the Unix epoch.
  var now: UInt64 { get }

  /// `count` cryptographically secure random bytes.
  func randomBytes(count: Int) -> [UInt8]

  /// A new software signing key for `purpose`, or the one whose secret is
  /// `rawRepresentation`.
  ///
  /// A backend generates no key of a legacy algorithm (``PublicKey/Algorithm/isLegacy``) and
  /// throws ``DiemError/unsupportedAlgorithm`` when `rawRepresentation` is `nil`; it still
  /// restores one from its secret so stored identities can migrate.
  func makePrivateKey(
    _ algorithm: PublicKey.Algorithm, for purpose: PublicKey.Purpose,
    restoring rawRepresentation: [UInt8]?
  ) async throws -> PrivateKey

  /// Whether `signature` is `key`'s signature over `message`.
  ///
  /// ``SignedMessage/verify(by:using:policy:)`` passes only canonical low-S P-256 and
  /// P-384 signatures of the algorithm's length, normalizing a stored record's high-S P-256
  /// signature first, so a backend may refuse high-S signatures as Diem's own backends do.
  func isValidSignature(_ signature: [UInt8], for message: [UInt8], by key: PublicKey)
    async throws -> Bool

  /// A new software encryption key, or the one whose secret is `rawRepresentation`.
  ///
  /// A backend generates no key of a legacy algorithm (``EncryptionPublicKey/Algorithm/isLegacy``)
  /// and throws ``DiemError/unsupportedAlgorithm`` when `rawRepresentation` is `nil`; it still
  /// restores one so what was sealed to it opens.
  func makeEncryptionKey(
    _ algorithm: EncryptionPublicKey.Algorithm, restoring rawRepresentation: [UInt8]?
  ) async throws -> EncryptionPrivateKey

  /// `plaintext` sealed to `key`. `context` is both the HPKE info and the associated data.
  ///
  /// A backend seals to no legacy recipient (``EncryptionPublicKey/Algorithm/isLegacy``) and
  /// throws ``DiemError/unsupportedAlgorithm`` for one.
  func seal(_ plaintext: [UInt8], to key: EncryptionPublicKey, context: [UInt8]) async throws
    -> SealedBox
}

extension CryptoBackend {
  /// A new software signing key for `purpose`, by default of the purpose's
  /// ``PublicKey/Purpose/defaultAlgorithm`` (ML-DSA-87 for identities, ML-DSA-65 for
  /// devices). A legacy algorithm throws ``DiemError/unsupportedAlgorithm``.
  public func makePrivateKey(
    _ algorithm: PublicKey.Algorithm? = nil, for purpose: PublicKey.Purpose
  ) async throws -> PrivateKey {
    let algorithm = algorithm ?? purpose.defaultAlgorithm
    guard !algorithm.isLegacy else { throw DiemError.unsupportedAlgorithm }
    return try await makePrivateKey(algorithm, for: purpose, restoring: nil)
  }

  /// A new software encryption key, X-Wing by default. A legacy algorithm throws
  /// ``DiemError/unsupportedAlgorithm``.
  public func makeEncryptionKey(_ algorithm: EncryptionPublicKey.Algorithm = .xWing)
    async throws -> EncryptionPrivateKey
  {
    guard !algorithm.isLegacy else { throw DiemError.unsupportedAlgorithm }
    return try await makeEncryptionKey(algorithm, restoring: nil)
  }
}
