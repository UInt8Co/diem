#if canImport(CryptoKit) && canImport(Security)
  import CryptoKit
  import Diem
  import DiemSwiftCrypto
  import DiemTesting
  import Foundation
  import Security
  import Testing

  /// Secure Enclave signing keys and Keychain X-Wing keys. These run only on an Apple host;
  /// a host without a working Secure Enclave or a test runner without a Keychain entitlement
  /// skips the affected test by returning early.
  ///
  /// None restores a reference as another algorithm than its own: CryptoKit traps on that.
  @Suite struct AppleHardwareKeyTests {
    let backend = SwiftCryptoBackend()
    let message = Array("message".utf8)
    let context = Array("Diem/test-context".utf8)

    static var hasSecureEnclave: Bool {
      guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else { return false }
      return SecureEnclave.isAvailable
    }

    func accessControl(_ flags: SecAccessControlCreateFlags) -> SecAccessControl {
      SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil)!
    }

    @Test(.enabled(if: AppleHardwareKeyTests.hasSecureEnclave)) func secureEnclaveKeysAreMLDSA65() async throws {
      let created: (key: PrivateKey, reference: Data)
      do {
        created = try PrivateKey.secureEnclave(for: .device, accessControl: accessControl(.privateKeyUsage))
      } catch DiemError.unsupportedAlgorithm {
        return  // This Secure Enclave's ML-DSA-65 signatures do not verify (a virtual machine).
      }
      let (key, reference) = created
      #expect(key.publicKey.algorithm == .mlDSA65 && key.protection == .hardware)
      #expect(key.rawRepresentation == nil)
      let signature = try await key.signature(for: message)
      #expect(try await backend.isValidSignature(signature, for: message, by: key.publicKey))

      let restored = try PrivateKey(secureEnclaveReference: reference, algorithm: .mlDSA65, for: .device)
      #expect(restored.publicKey == key.publicKey)
      #expect(try await backend.isValidSignature(
        await restored.signature(for: message), for: message, by: key.publicKey))

      for algorithm in [PublicKey.Algorithm.ed25519, .p384] {
        #expect(throws: DiemError.unsupportedAlgorithm) {
          try PrivateKey(secureEnclaveReference: reference, algorithm: algorithm, for: .device)
        }
      }
    }

    @Test(.enabled(if: AppleHardwareKeyTests.hasSecureEnclave)) func legacySecureEnclaveKeysStillRestore() async throws {
      let signing = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl(.privateKeyUsage))
      let key = try PrivateKey(secureEnclaveReference: signing.dataRepresentation, algorithm: .p256, for: .device)
      #expect(key.publicKey.algorithm == .p256)
      #expect(try await backend.isValidSignature(
        await key.signature(for: message), for: message, by: key.publicKey))

      let agreement = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl(.privateKeyUsage))
      let encryption = try EncryptionPrivateKey(secureEnclaveReference: agreement.dataRepresentation)
      #expect(encryption.publicKey.algorithm == .p256 && encryption.protection == .hardware)
      let box = try LegacySealing.seal(message, to: encryption.publicKey, context: context)
      #expect(try await encryption.open(box, context: context) == message)
    }

    @Test func keychainXWingKeysOpenUntilRemoved() async throws {
      guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else { return }
      let created: (key: EncryptionPrivateKey, reference: Data)
      do {
        created = try EncryptionPrivateKey.keychainXWing(accessControl: accessControl([]))
      } catch let error as NSError where error.code == Int(errSecMissingEntitlement) {
        return  // An unsigned test runner cannot use the data-protection Keychain.
      }
      let (key, reference) = created
      defer { try? EncryptionPrivateKey.removeKeychainKey(reference: reference) }
      #expect(key.publicKey.algorithm == .xWing && key.protection == .nonExportable)
      #expect(key.rawRepresentation == nil)

      let box = try await backend.seal(message, to: key.publicKey, context: context)
      #expect(try await key.open(box, context: context) == message)
      let restored = try EncryptionPrivateKey(keychainReference: reference)
      #expect(restored.publicKey == key.publicKey)
      #expect(try await restored.open(box, context: context) == message)

      try EncryptionPrivateKey.removeKeychainKey(reference: reference)
      try EncryptionPrivateKey.removeKeychainKey(reference: reference)
      await #expect(throws: (any Error).self) { try await restored.open(box, context: context) }

      var malformed = reference
      malformed[0] = 2
      for bad in [malformed, reference.dropLast(), Data()] {
        #expect(throws: DiemError.invalidKey) { try EncryptionPrivateKey(keychainReference: bad) }
      }
    }
  }
#endif
