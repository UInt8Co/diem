import Crypto
import Diem
import Foundation

/// Seals to a legacy recipient (X25519 or P-256), as Diem did before backends refused it.
///
/// Backends no longer seal to legacy recipients, but what was sealed to one must still open.
/// Tests build such records here, with the HPKE suites Diem used: X25519 with
/// ChaCha20-Poly1305 and P-256 with AES-256-GCM, both over SHA-256. `context` is both the
/// HPKE info and the associated data.
public enum LegacySealing {
  /// `plaintext` sealed to the legacy `key`; an X-Wing key throws
  /// ``Diem/DiemError/unsupportedAlgorithm`` (seal it with a backend).
  public static func seal(_ plaintext: [UInt8], to key: EncryptionPublicKey, context: [UInt8])
    throws -> SealedBox
  {
    var sender: HPKE.Sender
    switch key.algorithm {
    case .x25519:
      sender = try HPKE.Sender(
        recipientKey: Curve25519.KeyAgreement.PublicKey(rawRepresentation: key.rawRepresentation),
        ciphersuite: .Curve25519_SHA256_ChachaPoly, info: Data(context))
    case .p256:
      sender = try HPKE.Sender(
        recipientKey: P256.KeyAgreement.PublicKey(x963Representation: key.rawRepresentation),
        ciphersuite: .P256_SHA256_AES_GCM_256, info: Data(context))
    case .xWing:
      throw DiemError.unsupportedAlgorithm
    }
    return SealedBox(encapsulatedKey: Array(sender.encapsulatedKey),
      ciphertext: Array(try sender.seal(plaintext, authenticating: context)))
  }
}
