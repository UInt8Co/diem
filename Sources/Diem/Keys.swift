/// Where a private key's secret lives.
public enum KeyProtection: Sendable, Hashable {
  /// Secret bytes are in process memory and can be exported.
  case software
  /// A platform-held secret that cannot be exported, without a hardware guarantee: a
  /// non-extractable WebCrypto key, or a software key whose secret a platform key store wraps.
  case nonExportable
  /// The secret never leaves platform hardware such as the Secure Enclave or Android
  /// Keystore, whatever the key's algorithm.
  case hardware
}

/// The fixed time, 2027-01-01T00:00:00Z, from which applications stop accepting legacy keys
/// for the identities they choose.
///
/// It is protocol, not configuration. Diem itself enforces nothing by it: stored records keep
/// verifying, and only the application can tell which identities the cutoff covers, so the
/// application refuses fresh proofs and other uses of a legacy key (``PublicKey/Algorithm/isLegacy``)
/// from this time on.
public enum LegacyCutoff {
  /// 2027-01-01T00:00:00Z in Unix seconds.
  public static let time: UInt64 = 1_798_761_600

  /// Whether `time`, in Unix seconds, is at or after the cutoff.
  public static func isClosed(at time: UInt64) -> Bool { time >= Self.time }
}

/// A public signing key for one purpose.
public struct PublicKey: Hashable, Sendable {
  /// CBOR field keys.
  public static let cborKeyTag: UInt64 = 0
  public static let cborKeyVersion: UInt64 = 1
  public static let cborKeyPurpose: UInt64 = 2
  public static let cborKeyAlgorithm: UInt64 = 3
  public static let cborKeyRawRepresentation: UInt64 = 4

  /// What a signing key signs. Raw values are wire codes.
  ///
  /// A key serves exactly one purpose. Its ``PublicKey/encoding`` and ``PublicKey/id`` name
  /// the purpose, so records accept a key only in the role its purpose allows.
  public enum Purpose: UInt64, Hashable, Sendable, CaseIterable {
    /// Certifies an identity's devices and signs ``IdentitySuccession``s.
    case identity = 1
    /// Signs profile content and proofs for the identities that certify it.
    case device = 2

    /// The algorithm of new software keys for the purpose: ML-DSA-87 for identities, which
    /// sign rarely and anchor everything else, and ML-DSA-65 for devices, the algorithm
    /// platform hardware holds.
    public var defaultAlgorithm: Algorithm {
      switch self {
      case .identity: .mlDSA87
      case .device: .mlDSA65
      }
    }
  }

  /// A signature algorithm. Raw values are wire codes.
  public enum Algorithm: UInt64, Hashable, Sendable, CaseIterable {
    /// Ed25519 with a 32-byte public key and 64-byte signatures. Not post-quantum.
    case ed25519 = 1
    /// ECDSA P-256 over SHA-256, with a 65-byte SEC1 uncompressed key and 64-byte `r‖s`
    /// signatures. Diem signs canonical low-S (`1 <= s <= floor(n / 2)`); stored records
    /// also verify high-S (see ``SignaturePolicy``). Not post-quantum.
    case p256 = 2
    /// ML-DSA-65 with a 1952-byte public key, 3309-byte signatures and an empty context.
    /// The post-quantum default for device keys.
    case mlDSA65 = 5
    /// ECDSA P-384 over SHA-384, with a 97-byte SEC1 uncompressed key and 96-byte `r‖s`
    /// signatures, canonical low-S under every ``SignaturePolicy``. Not post-quantum; only
    /// for hardware that cannot hold ML-DSA-65 keys. It cannot be derived from a seed.
    case p384 = 7
    /// ML-DSA-87 with a 2592-byte public key, 4627-byte signatures and an empty context.
    /// The identity-key default. Code 8, because signing and encryption algorithms share
    /// one sequence of codes and X-Wing holds 6.
    case mlDSA87 = 8

    /// Whether the algorithm is a legacy one, Ed25519 or P-256: records signed with it keep
    /// verifying, but new identity keys use ML-DSA-87 and new device keys ML-DSA-65 or, in
    /// hardware without it, P-384.
    public var isLegacy: Bool {
      switch self {
      case .ed25519, .p256: true
      case .mlDSA65, .p384, .mlDSA87: false
      }
    }

    /// The exact length of a raw signature.
    var signatureLength: Int {
      switch self {
      case .ed25519, .p256: 64
      case .mlDSA65: 3309
      case .p384: 96
      case .mlDSA87: 4627
      }
    }
  }

  public let purpose: Purpose
  public let algorithm: Algorithm
  public let rawRepresentation: [UInt8]
  private var extensionFields = CBOR.Record()

  /// A key for `purpose` of `algorithm` with raw public key bytes.
  public init(purpose: Purpose, algorithm: Algorithm, rawRepresentation: [UInt8])
    throws(DiemError)
  {
    let (length, uncompressed) = switch algorithm {
    case .ed25519: (32, false)
    case .p256: (65, true)
    case .mlDSA65: (1952, false)
    case .p384: (97, true)
    case .mlDSA87: (2592, false)
    }
    guard rawRepresentation.count == length, !uncompressed || rawRepresentation[0] == 4 else {
      throw .invalidKey
    }
    self.purpose = purpose
    self.algorithm = algorithm
    self.rawRepresentation = rawRepresentation
  }

  /// Decodes a key from its ``encoding``.
  public init(encoding: [UInt8]) throws(DiemError) {
    let (purposeCode, code, raw, extensions) = try KeyEncoding.decode(encoding)
    guard let purpose = Purpose(rawValue: purposeCode), let algorithm = Algorithm(rawValue: code)
    else { throw .invalidKey }
    try self.init(purpose: purpose, algorithm: algorithm, rawRepresentation: raw)
    extensionFields = extensions
  }

  /// The purpose- and algorithm-qualified canonical encoding.
  public var encoding: [UInt8] {
    KeyEncoding.encode(purpose.rawValue, algorithm.rawValue, rawRepresentation, extensions: extensionFields)
  }

  /// The SHA-256 digest of ``encoding``.
  public var id: Digest { Digest(hashing: encoding) }

  /// The underlying cryptographic key material, independent of purpose or retained
  /// extension fields.
  struct Material: Hashable, Sendable {
    let algorithm: Algorithm
    let rawRepresentation: [UInt8]
  }

  var material: Material { Material(algorithm: algorithm, rawRepresentation: rawRepresentation) }

  /// Whether `other` has the same key material, whatever its purpose or extension fields.
  func hasSameMaterial(as other: PublicKey) -> Bool {
    material == other.material
  }
}

/// A private signing key held by a backend.
public struct PrivateKey: Sendable {
  public let publicKey: PublicKey
  public let protection: KeyProtection
  private let rawStorage: SecureBytes?
  /// The exportable secret of a ``KeyProtection/software`` key; `nil` for non-exportable and hardware keys.
  public var rawRepresentation: [UInt8]? { rawStorage?.bytes }
  private let sign: @Sendable ([UInt8]) async throws -> [UInt8]

  /// A key whose signatures `sign` produces. Backends create keys with this initializer.
  public init(
    publicKey: PublicKey, protection: KeyProtection, rawRepresentation: [UInt8]?,
    sign: @escaping @Sendable ([UInt8]) async throws -> [UInt8]
  ) {
    self.publicKey = publicKey
    self.protection = protection
    self.rawStorage = protection == .software ? rawRepresentation.map(SecureBytes.init) : nil
    self.sign = sign
  }

  /// A signature over `message`. P-256 and P-384 signatures are normalized to canonical
  /// low-S form.
  public func signature(for message: [UInt8]) async throws -> [UInt8] {
    let raw = try await sign(message)
    return switch publicKey.algorithm {
    case .p256: try P256Signature.normalize(raw)
    case .p384: try P384Signature.normalize(raw)
    case .ed25519, .mlDSA65, .mlDSA87: raw
    }
  }
}

/// A public key that others encrypt to. Its encoding names the encryption purpose, so it is
/// never read as a signing key.
public struct EncryptionPublicKey: Hashable, Sendable {
  /// CBOR field keys.
  public static let cborKeyTag: UInt64 = PublicKey.cborKeyTag
  public static let cborKeyVersion: UInt64 = PublicKey.cborKeyVersion
  public static let cborKeyPurpose: UInt64 = PublicKey.cborKeyPurpose
  public static let cborKeyAlgorithm: UInt64 = PublicKey.cborKeyAlgorithm
  public static let cborKeyRawRepresentation: UInt64 = PublicKey.cborKeyRawRepresentation

  /// An HPKE key-encapsulation algorithm. Raw values are wire codes.
  public enum Algorithm: UInt64, Hashable, Sendable, CaseIterable {
    /// X25519 with HKDF-SHA256 and ChaCha20-Poly1305. Not post-quantum.
    case x25519 = 3
    /// P-256 with HKDF-SHA256 and AES-256-GCM, using a 65-byte SEC1 uncompressed key.
    /// Not post-quantum.
    case p256 = 4
    /// X-Wing (ML-KEM-768 with X25519), HKDF-SHA256 and AES-256-GCM. The post-quantum
    /// default.
    case xWing = 6

    /// Whether the algorithm is a legacy one, X25519 or P-256: keys of it still open what
    /// was sealed to them, but new keys use X-Wing.
    public var isLegacy: Bool {
      switch self {
      case .x25519, .p256: true
      case .xWing: false
      }
    }
  }

  public let algorithm: Algorithm
  public let rawRepresentation: [UInt8]
  private var extensionFields = CBOR.Record()

  /// A key of `algorithm` with raw public key bytes.
  public init(algorithm: Algorithm, rawRepresentation: [UInt8]) throws(DiemError) {
    let length = switch algorithm {
    case .x25519: 32
    case .p256: 65
    case .xWing: 1216
    }
    guard rawRepresentation.count == length, algorithm != .p256 || rawRepresentation[0] == 4 else {
      throw .invalidKey
    }
    self.algorithm = algorithm
    self.rawRepresentation = rawRepresentation
  }

  /// Decodes a key from its ``encoding``.
  public init(encoding: [UInt8]) throws(DiemError) {
    let (purpose, code, raw, extensions) = try KeyEncoding.decode(encoding)
    guard purpose == KeyEncoding.encryptionPurpose, let algorithm = Algorithm(rawValue: code)
    else { throw .invalidKey }
    try self.init(algorithm: algorithm, rawRepresentation: raw)
    extensionFields = extensions
  }

  /// The purpose- and algorithm-qualified canonical encoding.
  public var encoding: [UInt8] {
    KeyEncoding.encode(KeyEncoding.encryptionPurpose, algorithm.rawValue, rawRepresentation, extensions: extensionFields)
  }

  /// The SHA-256 digest of ``encoding``.
  public var id: Digest { Digest(hashing: encoding) }
}

/// A private decryption key held by a backend.
public struct EncryptionPrivateKey: Sendable {
  public let publicKey: EncryptionPublicKey
  public let protection: KeyProtection
  private let rawStorage: SecureBytes?
  /// The exportable secret of a ``KeyProtection/software`` key; `nil` for non-exportable and hardware keys.
  public var rawRepresentation: [UInt8]? { rawStorage?.bytes }
  private let openBox: @Sendable (SealedBox, [UInt8]) async throws -> [UInt8]

  /// A key whose boxes `open` decrypts. Backends create keys with this initializer.
  public init(
    publicKey: EncryptionPublicKey, protection: KeyProtection, rawRepresentation: [UInt8]?,
    open: @escaping @Sendable (SealedBox, [UInt8]) async throws -> [UInt8]
  ) {
    self.publicKey = publicKey
    self.protection = protection
    self.rawStorage = protection == .software ? rawRepresentation.map(SecureBytes.init) : nil
    self.openBox = open
  }

  /// The plaintext of `box`, sealed to this key with `context`.
  public func open(_ box: SealedBox, context: [UInt8]) async throws -> [UInt8] {
    try await openBox(box, context)
  }
}

/// An RFC 9180 base-mode HPKE ciphertext.
public struct SealedBox: Hashable, Sendable {
  public let encapsulatedKey: [UInt8]
  public let ciphertext: [UInt8]

  public init(encapsulatedKey: [UInt8], ciphertext: [UInt8]) {
    self.encapsulatedKey = encapsulatedKey
    self.ciphertext = ciphertext
  }
}

/// Integer-keyed key record. Purposes 1 and 2 are the signing
/// ``PublicKey/Purpose`` codes; 3 is encryption.
enum KeyEncoding {
  static let encryptionPurpose: UInt64 = 3

  static func encode(
    _ purpose: UInt64, _ algorithm: UInt64, _ raw: [UInt8], extensions: CBOR.Record
  ) -> [UInt8] {
    CBOR.record(
      [
        PublicKey.cborKeyTag: .text("Diem/key"), PublicKey.cborKeyVersion: .unsigned(3),
        PublicKey.cborKeyPurpose: .unsigned(purpose),
        PublicKey.cborKeyAlgorithm: .unsigned(algorithm),
        PublicKey.cborKeyRawRepresentation: .bytes(raw),
      ], retaining: extensions
    ).encoded
  }

  /// The purpose, algorithm, raw key and retained extensions of a key record.
  static func decode(_ encoding: [UInt8]) throws(DiemError)
    -> (UInt64, UInt64, [UInt8], CBOR.Record)
  {
    let a = try CBOR(decoding: encoding).recordValue(
      requiredKeys: PublicKey.cborKeyTag..<(PublicKey.cborKeyRawRepresentation + 1))
    guard a[PublicKey.cborKeyTag]! == .text("Diem/key"),
      a[PublicKey.cborKeyVersion]! == .unsigned(3)
    else { throw .invalidKey }
    return try (
      a[PublicKey.cborKeyPurpose]!.unsignedValue(), a[PublicKey.cborKeyAlgorithm]!.unsignedValue(),
      a[PublicKey.cborKeyRawRepresentation]!.bytesValue(),
      a.extensions(above: PublicKey.cborKeyRawRepresentation)
    )
  }
}
