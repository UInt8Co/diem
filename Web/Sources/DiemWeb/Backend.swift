@_exported import Diem
import JavaScriptKit
import JavaScriptEventLoop

/// A ``CryptoBackend`` whose keys stay in JavaScript, usually as WebCrypto keys.
///
/// `crypto` supplies `random(count)`, `publicKey(role)` (`"identity"` or `"device"`: raw
/// key bytes, whose length names the algorithm, see ``signingAlgorithm(keyLength:)``),
/// `sign(role, message)` and `verify(key, message, signature)`. Restoring an identity from
/// its seed uses `restorePublicKey(raw, algorithm)` and `signRestored(raw, message,
/// algorithm)` with Diem's algorithm code (Ed25519, ML-DSA-65 or ML-DSA-87); X-Wing HPKE uses
/// `encryptionPublicKey()`, `seal(recipient, plaintext, context)` and `open(encapsulatedKey,
/// ciphertext, context)`. An operation needs only the callbacks it reaches. Diem owns every
/// certificate, profile and wire rule.
///
/// The WASM target is single-threaded; each call retains its own callbacks.
public struct BrowserBackend: CryptoBackend, @unchecked Sendable {
  public let now: UInt64
  public let crypto: JSObject

  public init(now: UInt64, crypto: JSObject) {
    self.now = now
    self.crypto = crypto
  }

  public func randomBytes(count: Int) -> [UInt8] { bytes(crypto.random!(count)) }

  /// The algorithm of the key `crypto.publicKey(role)` returns, from its length.
  public func signingAlgorithm(role: String) throws(DiemError) -> PublicKey.Algorithm {
    guard let algorithm = DiemWeb.signingAlgorithm(keyLength: bytes(crypto.publicKey!(role)).count) else {
      throw .unsupportedAlgorithm
    }
    return algorithm
  }

  /// The key in JavaScript for `purpose`, which must be of `algorithm`; or, with
  /// `rawRepresentation`, an Ed25519, ML-DSA-65 or ML-DSA-87 identity restored from its seed.
  public func makePrivateKey(_ algorithm: PublicKey.Algorithm, for purpose: PublicKey.Purpose,
    restoring rawRepresentation: [UInt8]?) async throws -> PrivateKey {
    if let rawRepresentation {
      guard [.ed25519, .mlDSA65, .mlDSA87].contains(algorithm), purpose == .identity else {
        throw DiemError.unsupportedAlgorithm
      }
      let code = Int(algorithm.rawValue)
      let raw = bytes(try await JSPromise(crypto.restorePublicKey!(rawRepresentation, code).object!)!.value)
      return try PrivateKey(publicKey: PublicKey(purpose: purpose, algorithm: algorithm,
        rawRepresentation: raw), protection: .software, rawRepresentation: rawRepresentation) { message in
        bytes(try await JSPromise(crypto.signRestored!(rawRepresentation, message, code).object!)!.value)
      }
    }
    let role = purpose == .identity ? "identity" : "device"
    guard try signingAlgorithm(role: role) == algorithm else { throw DiemError.unsupportedAlgorithm }
    let raw = bytes(crypto.publicKey!(role))
    return try PrivateKey(publicKey: PublicKey(purpose: purpose, algorithm: algorithm,
      rawRepresentation: raw), protection: .nonExportable, rawRepresentation: nil) { message in
      let signature = bytes(try await JSPromise(crypto.sign!(role, message).object!)!.value)
      switch algorithm {
      case .p256: return try P256Signature.normalize(signature)
      case .p384: return try P384Signature.normalize(signature)
      case .ed25519, .mlDSA65, .mlDSA87: return signature
      }
    }
  }

  /// Strict for P-256 and P-384: Diem passes only low-S signatures, normalizing a stored
  /// record's high-S P-256 signature first.
  public func isValidSignature(_ signature: [UInt8], for message: [UInt8], by key: PublicKey) async throws -> Bool {
    switch key.algorithm {
    case .p256: guard P256Signature.isCanonical(signature) else { return false }
    case .p384: guard P384Signature.isCanonical(signature) else { return false }
    case .ed25519, .mlDSA65, .mlDSA87: break
    }
    return try await JSPromise(crypto.verify!(
      key.rawRepresentation, message, signature).object!)!.value.boolean!
  }

  /// A fresh X-Wing recipient held in JavaScript. Diem seals only to X-Wing, and a web link
  /// recipient is ephemeral, so no legacy encryption key is ever generated or restored here.
  public func makeEncryptionKey(_ algorithm: EncryptionPublicKey.Algorithm,
    restoring rawRepresentation: [UInt8]?) async throws -> EncryptionPrivateKey {
    guard algorithm == .xWing, rawRepresentation == nil else { throw DiemError.unsupportedAlgorithm }
    let raw = bytes(crypto.encryptionPublicKey!())
    guard raw.count == 1216 else { throw DiemError.unsupportedAlgorithm }
    return try EncryptionPrivateKey(publicKey: EncryptionPublicKey(algorithm: algorithm,
      rawRepresentation: raw), protection: .software,
      rawRepresentation: nil) { box, context in
        secretBytes(try await JSPromise(crypto.open!(box.encapsulatedKey, box.ciphertext, context).object!)!.value)
      }
  }

  public func seal(_ plaintext: [UInt8], to key: EncryptionPublicKey, context: [UInt8]) async throws -> SealedBox {
    guard key.algorithm == .xWing else { throw DiemError.unsupportedAlgorithm }
    let box = try await JSPromise(crypto.seal!(key.rawRepresentation, plaintext, context).object!)!.value.object!
    return SealedBox(encapsulatedKey: bytes(box.encapsulatedKey), ciphertext: bytes(box.ciphertext))
  }
}

/// The signing algorithm of a raw public key of `keyLength` bytes: 32 Ed25519, 65 P-256,
/// 97 P-384, 1952 ML-DSA-65 or 2592 ML-DSA-87.
public func signingAlgorithm(keyLength: Int) -> PublicKey.Algorithm? {
  switch keyLength {
  case 32: .ed25519
  case 65: .p256
  case 97: .p384
  case 1952: .mlDSA65
  case 2592: .mlDSA87
  default: nil
  }
}

/// Copies a JavaScript array-like of bytes.
public func bytes(_ value: JSValue) -> [UInt8] {
  let array = JSObject.global.Array.from(value)
  return (0..<Int(array.length.number!)).map { UInt8(array[$0].number!) }
}

/// Copies a JavaScript byte array, then zeroes it.
public func secretBytes(_ value: JSValue) -> [UInt8] {
  let array = value.object!
  defer { _ = array.fill!(0) }
  return (0..<Int(array.length.number!)).map { UInt8(array[$0].number!) }
}

/// A JavaScript time in whole seconds, at most `Number.MAX_SAFE_INTEGER`.
public func seconds(_ value: Double) -> UInt64? {
  guard let time = UInt64(exactly: value), time <= 9_007_199_254_740_991 else { return nil }
  return time
}
