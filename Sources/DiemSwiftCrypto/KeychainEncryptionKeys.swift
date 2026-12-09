#if canImport(CryptoKit) && canImport(Security)
  import CryptoKit
  import Diem
  import Foundation
  import Security

  extension EncryptionPrivateKey {
    /// A new X-Wing encryption key whose 32-byte seed lives in a Keychain item on this device,
    /// and the opaque reference that restores it.
    ///
    /// The Secure Enclave holds no X-Wing keys, so the seed is a generic-password item in the
    /// data-protection Keychain, never synchronized, guarded by `accessControl`. Pass a
    /// this-device-only accessibility such as
    /// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. The key reports
    /// ``Diem/KeyProtection/nonExportable``: Diem reads the seed for each
    /// ``Diem/EncryptionPrivateKey/open(_:context:)`` and wipes its copy afterwards.
    ///
    /// Throws ``Diem/DiemError/unsupportedAlgorithm`` before OS 26. A Keychain failure is an
    /// `NSError` in `NSOSStatusErrorDomain` carrying the `OSStatus`.
    public static func keychainXWing(
      accessControl: SecAccessControl, accessGroup: String? = nil
    ) throws -> (key: EncryptionPrivateKey, reference: Data) {
      guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
        throw DiemError.unsupportedAlgorithm
      }
      let key = try XWingMLKEM768X25519.PrivateKey()
      var seed = key.seedRepresentation
      defer { KeychainXWingItem.wipe(&seed) }
      let item = KeychainXWingItem(
        id: Data((0..<KeychainXWingItem.idCount).map { _ in UInt8.random(in: .min ... .max) }),
        publicKey: key.publicKey.rawRepresentation)
      do {
        var attributes = item.query(accessGroup: accessGroup)
        attributes[kSecAttrAccessControl] = accessControl
        attributes[kSecValueData] = seed
        try KeychainXWingItem.check(SecItemAdd(attributes as CFDictionary, nil))
      }
      return (try EncryptionPrivateKey(keychainReference: item.reference, accessGroup: accessGroup), item.reference)
    }

    /// The Keychain X-Wing key that `reference` names on this device.
    ///
    /// Restoring reads no secret, so it neither prompts nor checks that the item still
    /// exists; each ``Diem/EncryptionPrivateKey/open(_:context:)`` reads the item. Throws
    /// ``Diem/DiemError/invalidKey`` for a malformed reference and
    /// ``Diem/DiemError/unsupportedAlgorithm`` before OS 26.
    public init(keychainReference reference: Data, accessGroup: String? = nil) throws {
      guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
        throw DiemError.unsupportedAlgorithm
      }
      let item = try KeychainXWingItem(reference: reference)
      let publicKey = try normalized(.invalidKey) {
        try XWingMLKEM768X25519.PublicKey(rawRepresentation: item.publicKey)
      }
      try self.init(
        publicKey: EncryptionPublicKey(algorithm: .xWing, rawRepresentation: Array(item.publicKey)),
        protection: .nonExportable, rawRepresentation: nil
      ) { box, context in
        var seed = try item.readSeed(accessGroup: accessGroup)
        defer { KeychainXWingItem.wipe(&seed) }
        return try HPKEOpen.open(box, context: context) {
          let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: publicKey)
          return try HPKE.Recipient(
            privateKey: key, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
            info: Data(context), encapsulatedKey: Data(box.encapsulatedKey))
        }
      }
    }

    /// Deletes the Keychain item that `reference` names. Deleting an item that is already
    /// gone succeeds.
    public static func removeKeychainKey(reference: Data, accessGroup: String? = nil) throws {
      let item = try KeychainXWingItem(reference: reference)
      let status = SecItemDelete(item.query(accessGroup: accessGroup) as CFDictionary)
      guard status != errSecItemNotFound else { return }
      try KeychainXWingItem.check(status)
    }
  }

  /// A Keychain X-Wing seed's item name and public key. Its reference is a version byte (1),
  /// the 16-byte item ID and the 1,216-byte X-Wing public key.
  private struct KeychainXWingItem: Sendable {
    static let service = "Diem X-Wing seed"
    static let version: UInt8 = 1
    static let idCount = 16
    static let publicKeyCount = 1216

    let id: Data
    let publicKey: Data

    init(id: Data, publicKey: Data) {
      self.id = id
      self.publicKey = publicKey
    }

    init(reference: Data) throws {
      let bytes = Array(reference)
      guard bytes.count == 1 + Self.idCount + Self.publicKeyCount, bytes[0] == Self.version else {
        throw DiemError.invalidKey
      }
      id = Data(bytes[1...Self.idCount])
      publicKey = Data(bytes[(1 + Self.idCount)...])
    }

    var reference: Data { Data([Self.version]) + id + publicKey }

    /// The attributes that name the item.
    func query(accessGroup: String?) -> [CFString: Any] {
      var query: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: Self.service,
        kSecAttrAccount: id.map { String(format: "%02x", $0) }.joined(),
        kSecAttrSynchronizable: false,
        kSecUseDataProtectionKeychain: true,
      ]
      if let accessGroup { query[kSecAttrAccessGroup] = accessGroup }
      return query
    }

    func readSeed(accessGroup: String?) throws -> Data {
      var attributes = self.query(accessGroup: accessGroup)
      attributes[kSecReturnData] = true
      attributes[kSecMatchLimit] = kSecMatchLimitOne
      var result: CFTypeRef?
      try Self.check(SecItemCopyMatching(attributes as CFDictionary, &result))
      guard let seed = result as? Data, seed.count == 32 else { throw DiemError.invalidKey }
      return seed
    }

    static func check(_ status: OSStatus) throws {
      guard status == errSecSuccess else {
        throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
      }
    }

    /// Zeroes `seed`'s bytes. Copies the Keychain or CryptoKit made are beyond Diem's reach.
    static func wipe(_ seed: inout Data) {
      seed.withUnsafeMutableBytes { buffer in
        guard let base = buffer.baseAddress, buffer.count > 0 else { return }
        _ = memset_s(base, buffer.count, 0, buffer.count)
      }
    }
  }
#endif
