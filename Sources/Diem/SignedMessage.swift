/// A message and a signature over it.
public struct SignedMessage: Hashable, Sendable {
  /// CBOR field keys.
  public static let cborKeyMessage: UInt64 = 0
  public static let cborKeySignature: UInt64 = 1

  private var extensionFields = CBOR.Record()

  public let message: [UInt8]
  public let signature: [UInt8]

  public init(message: [UInt8], signature: [UInt8]) {
    self.message = message
    self.signature = signature
  }

  /// `message` signed with `key`. An encoding over ``CBOR/maximumBytes``, which
  /// ``init(encoding:)`` would refuse, throws ``DiemError/invalidEncoding``.
  public init(signing message: [UInt8], with key: PrivateKey) async throws {
    self.init(message: message, signature: try await key.signature(for: message))
    guard encoding.count <= CBOR.maximumBytes else { throw DiemError.invalidEncoding }
  }

  /// Decodes a signed message from its ``encoding``.
  public init(encoding: [UInt8]) throws(DiemError) {
    let a = try CBOR(decoding: encoding).recordValue(
      requiredKeys: Self.cborKeyMessage..<(Self.cborKeySignature + 1))
    try self.init(
      message: a[Self.cborKeyMessage]!.bytesValue(),
      signature: a[Self.cborKeySignature]!.bytesValue())
    extensionFields = a.extensions(above: Self.cborKeySignature)
  }

  /// The canonical encoding.
  public var encoding: [UInt8] {
    CBOR.record(
      [Self.cborKeyMessage: .bytes(message), Self.cborKeySignature: .bytes(signature)],
      retaining: extensionFields
    ).encoded
  }

  var coreEncoding: [UInt8] {
    CBOR.record([
      Self.cborKeyMessage: .bytes(message), Self.cborKeySignature: .bytes(signature),
    ]).encoded
  }

  /// The SHA-256 digest of ``message``.
  public var digest: Digest { Digest(hashing: message) }

  /// The SHA-256 digest of ``message`` and ``signature``, excluding unauthenticated
  /// outer envelope extension fields.
  public var checksum: Digest { Digest(hashing: coreEncoding) }

  /// Throws ``DiemError/invalidSignature`` unless `key` signed ``message``.
  ///
  /// `policy` says whether the signature is fresh or a stored record's; see
  /// ``SignaturePolicy``. The default, ``SignaturePolicy/fresh``, requires a canonical
  /// low-S P-256 signature. ``SignaturePolicy/stored`` also accepts the high-S form, which
  /// the backend checks as its low-S equivalent; ``signature`` itself is never changed.
  /// A P-384 signature must be canonical low-S under either policy. A signature of the
  /// wrong length for `key`'s algorithm is refused before the backend sees it.
  public func verify(
    by key: PublicKey, using backend: some CryptoBackend, policy: SignaturePolicy = .fresh
  ) async throws {
    guard signature.count == key.algorithm.signatureLength else {
      throw DiemError.invalidSignature
    }
    var signature = signature
    switch key.algorithm {
    case .p256:
      switch policy {
      case .fresh:
        guard P256Signature.isCanonical(signature) else { throw DiemError.invalidSignature }
      case .stored:
        signature = try P256Signature.normalize(signature)
      }
    case .p384:
      guard P384Signature.isCanonical(signature) else { throw DiemError.invalidSignature }
    case .ed25519, .mlDSA65, .mlDSA87:
      break
    }
    guard try await backend.isValidSignature(signature, for: message, by: key) else {
      throw DiemError.invalidSignature
    }
  }
}

/// Which P-256 signature forms a verifier accepts, chosen by how the signed record is used.
///
/// Diem signs canonical low-S P-256 signatures (`1 <= s <= floor(n / 2)`) everywhere.
/// Before it enforced that, P-256 signers (WebCrypto, the Secure Enclave and other
/// platform keys) produced either `(r, s)` or its equally valid twin `(r, n - s)`, and
/// records signed then are still stored and served. A record that is stored and verified
/// again later must keep verifying exactly as stored, so it accepts both forms; a
/// signature made for immediate verification has no such history and must be low-S.
/// Ed25519 and ML-DSA signatures are verified the same way under either policy, and
/// P-384 signatures, which no record predates the rule for, must be low-S under both.
public enum SignaturePolicy: Hashable, Sendable {
  /// A one-shot signature checked when it is made, such as a proof answering a challenge:
  /// P-256 signatures must be canonical low-S.
  case fresh
  /// A published or stored record verified again later, such as profile content or a
  /// device certificate: P-256 signatures may also be high-S, as records signed before
  /// Diem enforced low-S are. Anyone can therefore turn such a record into a verifying
  /// twin with a different ``SignedMessage/checksum``; its ``SignedMessage/digest`` is
  /// unchanged.
  case stored
}

/// A period from ``notBefore`` until, but excluding, ``expiresAt``, in Unix seconds.
public struct Validity: Hashable, Sendable {
  public let notBefore: UInt64
  public let expiresAt: UInt64

  /// A non-empty period.
  public init(notBefore: UInt64, expiresAt: UInt64) throws(DiemError) {
    guard notBefore < expiresAt, expiresAt <= UInt64(Int64.max) else { throw .invalidValidity }
    self.notBefore = notBefore
    self.expiresAt = expiresAt
  }

  /// The period of `lifetime` seconds starting at `start`.
  public init(starting start: UInt64, lifetime: UInt64) throws(DiemError) {
    guard lifetime <= UInt64(Int64.max), start <= UInt64(Int64.max) - lifetime else {
      throw .invalidValidity
    }
    try self.init(notBefore: start, expiresAt: start + lifetime)
  }

  /// The period's length in seconds.
  public var lifetime: UInt64 { expiresAt - notBefore }

  /// Whether `time` is within the period.
  public func contains(_ time: UInt64) -> Bool { notBefore <= time && time < expiresAt }

  /// Whether this period lies entirely within `other`.
  public func isWithin(_ other: Validity) -> Bool {
    other.notBefore <= notBefore && expiresAt <= other.expiresAt
  }

  func require(at time: UInt64, maximumLifetime: UInt64) throws(DiemError) {
    guard lifetime <= maximumLifetime else { throw .invalidValidity }
    guard contains(time) else { throw .expired }
  }
}
