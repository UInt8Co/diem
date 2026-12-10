#if canImport(CryptoKit) && canImport(Security)
  import CryptoKit
  import Diem
  import Foundation
  import Security

  /// Whether this device's Secure Enclave makes ML-DSA-65 signatures that verify, checked once
  /// with a throwaway key that needs no user presence. A virtual machine can report a Secure
  /// Enclave whose ML-DSA-65 signatures do not verify; a key made there would sign records
  /// that nobody can check.
  private enum SecureEnclaveMLDSA65 {
    static let signsVerifiably: Bool = {
      guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *),
        SecureEnclave.isAvailable
      else { return false }
      do {
        let key = try SecureEnclave.MLDSA65.PrivateKey()
        let probe = Data("Diem/secure-enclave-probe".utf8)
        let signature = try key.signature(for: probe)
        return try MLDSA65.PublicKey(rawRepresentation: key.publicKey.rawRepresentation)
          .isValidSignature(signature, for: probe)
      } catch {
        return false
      }
    }()
  }

  extension PrivateKey {
    /// A new ML-DSA-65 signing key for `purpose` generated inside the Secure Enclave, and the
    /// opaque reference that restores it on this device.
    ///
    /// Throws ``Diem/DiemError/unsupportedAlgorithm`` before OS 26, without a Secure Enclave,
    /// or when this device's Secure Enclave makes ML-DSA-65 signatures that do not verify, as a
    /// virtual machine's can. Store the reference with its algorithm:
    /// ``init(secureEnclaveReference:algorithm:for:)`` needs both.
    public static func secureEnclave(
      for purpose: PublicKey.Purpose, accessControl: SecAccessControl
    ) throws -> (key: PrivateKey, reference: Data) {
      guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *),
        SecureEnclaveMLDSA65.signsVerifiably
      else { throw DiemError.unsupportedAlgorithm }
      let key = try SecureEnclave.MLDSA65.PrivateKey(accessControl: accessControl)
      return (try PrivateKey(key, purpose: purpose), key.dataRepresentation)
    }

    /// The Secure Enclave signing key for `purpose` that `reference` names on this device.
    ///
    /// `algorithm` is the one the reference was stored with: ``Diem/PublicKey/Algorithm/mlDSA65``,
    /// or ``Diem/PublicKey/Algorithm/p256`` to restore a legacy key, which Diem no longer
    /// generates. Any other algorithm throws ``Diem/DiemError/unsupportedAlgorithm``; a
    /// reference that does not restore throws ``Diem/DiemError/invalidKey``. Restoring a
    /// reference as another algorithm than the one it was stored with is a programming error:
    /// CryptoKit can trap on it instead of throwing.
    public init(
      secureEnclaveReference reference: Data, algorithm: PublicKey.Algorithm,
      for purpose: PublicKey.Purpose
    ) throws {
      switch algorithm {
      case .mlDSA65:
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
          throw DiemError.unsupportedAlgorithm
        }
        let key = try normalized(.invalidKey) {
          try SecureEnclave.MLDSA65.PrivateKey(dataRepresentation: reference)
        }
        try self.init(key, purpose: purpose)
      case .p256:
        let key = try normalized(.invalidKey) {
          try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: reference)
        }
        try self.init(key, purpose: purpose)
      case .ed25519, .p384:
        throw DiemError.unsupportedAlgorithm
      }
    }

    @available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *)
    private init(_ key: SecureEnclave.MLDSA65.PrivateKey, purpose: PublicKey.Purpose) throws {
      try self.init(
        publicKey: PublicKey(purpose: purpose, algorithm: .mlDSA65, rawRepresentation: Array(key.publicKey.rawRepresentation)),
        protection: .hardware, rawRepresentation: nil
      ) { try Array(key.signature(for: $0)) }
    }

    private init(_ key: SecureEnclave.P256.Signing.PrivateKey, purpose: PublicKey.Purpose) throws {
      try self.init(
        publicKey: PublicKey(purpose: purpose, algorithm: .p256, rawRepresentation: Array(key.publicKey.x963Representation)),
        protection: .hardware, rawRepresentation: nil
      ) { try P256Signature.normalize(Array(key.signature(for: $0).rawRepresentation)) }
    }
  }

  extension EncryptionPrivateKey {
    /// The legacy P-256 Secure Enclave encryption key that `reference` names on this device.
    ///
    /// Diem no longer creates these keys and refuses to seal to them. Restore one only to open
    /// what was sealed to it, such as a stored ``Diem/SealedIdentitySeed``, and re-seal it to
    /// an X-Wing key from ``keychainXWing(accessControl:accessGroup:)``.
    public init(secureEnclaveReference reference: Data) throws {
      let key = try normalized(.invalidKey) {
        try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: reference)
      }
      try self.init(key)
    }

    private init(_ key: SecureEnclave.P256.KeyAgreement.PrivateKey) throws {
      try self.init(
        publicKey: EncryptionPublicKey(algorithm: .p256, rawRepresentation: Array(key.publicKey.x963Representation)),
        protection: .hardware, rawRepresentation: nil
      ) { box, context in
        try HPKEOpen.open(box, context: context) {
          try HPKE.Recipient(
            privateKey: key, ciphersuite: .P256_SHA256_AES_GCM_256, info: Data(context),
            encapsulatedKey: Data(box.encapsulatedKey))
        }
      }
    }
  }
#endif
