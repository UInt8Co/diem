import Diem
import DiemTesting

typealias TestIdentity = BasicIdentity<ProfileRecord>

extension ApplicationID {
  /// The application whose field holds test data.
  static let test = try! ApplicationID("org.example.test")
}

extension ProfileFields {
  /// Opaque test data in the test application's field.
  static func data(_ bytes: [UInt8]) -> Self {
    Self(applications: [.test: .bytes(bytes)])
  }
}

extension CryptoBackend {
  /// A software signing key of any algorithm, restored from random bytes, so tests also get
  /// keys of algorithms the backend restores but does not generate.
  func restoredKey(_ algorithm: PublicKey.Algorithm, for purpose: PublicKey.Purpose)
    async throws -> PrivateKey
  {
    try await makePrivateKey(
      algorithm, for: purpose, restoring: randomBytes(count: algorithm == .p384 ? 48 : 32))
  }
}

extension IdentityPrivateKey {
  /// A software identity key of any algorithm; see ``CryptoBackend/restoredKey(_:for:)``.
  static func restored(_ algorithm: PublicKey.Algorithm, using backend: some CryptoBackend)
    async throws -> Self
  {
    try Self(await backend.restoredKey(algorithm, for: .identity))
  }
}

extension DevicePrivateKey {
  /// A software device key of any algorithm; see ``CryptoBackend/restoredKey(_:for:)``.
  static func restored(_ algorithm: PublicKey.Algorithm, using backend: some CryptoBackend)
    async throws -> Self
  {
    try Self(await backend.restoredKey(algorithm, for: .device))
  }
}
