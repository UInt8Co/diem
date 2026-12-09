import Diem

/// The body of a name transfer: the successor's profile and the ``IdentitySuccession`` that
/// authorizes moving the predecessor's names to it.
///
/// A client sends it with ``ProfileHostingClient/transfer(_:succession:via:proofs:)``; a
/// host decodes it with ``init(encoding:)`` and verifies it with ``verify(using:)`` before
/// it applies its own rules (the predecessor's stored profile, names, the legacy cutoff).
/// The profile is an ordinary publication of the successor. Unknown integer keys above
/// ``cborKeyProfile`` and application fields are kept on re-encode.
public struct HostingSuccession: Hashable, Sendable {
  /// CBOR field keys.
  public static let cborKeyTag: UInt64 = 0
  public static let cborKeyVersion: UInt64 = 1
  public static let cborKeySuccession: UInt64 = 2
  public static let cborKeyProfile: UInt64 = 3

  /// The largest encoding a transfer body may have: one CBOR encoding.
  public static var maximumBytes: Int { CBOR.maximumBytes }

  static let tag = CBOR.text("Diem/hosting-succession")
  static let version: UInt64 = 1

  /// The succession whose ``IdentitySuccession/successor`` is the profile's identity key.
  public let succession: IdentitySuccession
  /// The successor's profile, as it would be published.
  public let profile: ProfileRecord
  private var extensionFields = CBOR.Record()

  /// The body that publishes `profile` as the successor of `succession`.
  ///
  /// Throws ``DiemError/identityMismatch`` when the succession's successor is not the
  /// profile's identity key, and ``DiemError/invalidEncoding`` when the body would exceed
  /// ``maximumBytes``.
  public init(succession: IdentitySuccession, profile: some Profile) throws(DiemError) {
    guard succession.successor.id == profile.id else { throw .identityMismatch }
    self.succession = succession
    self.profile = profile.record
    guard encoding.count <= Self.maximumBytes else { throw .invalidEncoding }
  }

  /// Decodes a body from its ``encoding``, checking its structure only: the tag, the
  /// version, a well-formed succession and profile, and that the succession's successor is
  /// the profile's identity key (otherwise ``DiemError/identityMismatch``). Any other
  /// failure is ``DiemError/invalidEncoding``. Call ``verify(using:)`` before relying on it.
  public init(encoding: [UInt8]) throws(DiemError) {
    guard encoding.count <= Self.maximumBytes else { throw .invalidEncoding }
    let record = try CBOR(decoding: encoding).recordValue(
      tag: Self.tag, version: Self.version,
      requiredKeys: Self.cborKeyTag..<(Self.cborKeyProfile + 1))
    succession = try IdentitySuccession(
      encoding: record[Self.cborKeySuccession]!.bytesValue())
    let profileBytes = try record[Self.cborKeyProfile]!.bytesValue()
    do { profile = try ProfileRecord(encoding: profileBytes) } catch { throw .invalidEncoding }
    guard succession.successor.id == profile.id else { throw .identityMismatch }
    extensionFields = record.extensions(above: Self.cborKeyProfile)
  }

  /// Verifies the succession (``IdentitySuccession/verify(using:)``) and the profile's
  /// certificates and signature at the start of its own validity. A host also checks that
  /// the profile is valid now, as for any publication.
  public func verify(using backend: some CryptoBackend) async throws {
    try await succession.verify(using: backend)
    try await profile.verify(using: backend, at: profile.validity.notBefore)
  }

  /// The canonical encoding, retaining unknown fields of a decoded body.
  public var encoding: [UInt8] {
    CBOR.record([
      Self.cborKeyTag: Self.tag,
      Self.cborKeyVersion: .unsigned(Self.version),
      Self.cborKeySuccession: .bytes(succession.encoding),
      Self.cborKeyProfile: .bytes(profile.encoding),
    ], retaining: extensionFields).encoded
  }
}
