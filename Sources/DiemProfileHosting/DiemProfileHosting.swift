#if ProfileHostingServer
import Diem
import DiemProfileHostingClient
import DiemSwiftCrypto
import Hummingbird

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// First-come name claims and signed profile publication under one hosting domain.
public actor DiemProfileHosting {
  /// Where every hosted name serves and accepts its profile.
  public static let profilePath = "/.well-known/diem/profile.cbor"

  public nonisolated let configuration: DiemProfileHostingConfiguration
  /// ``profilePath`` followed by the aliases given at initialization.
  public nonisolated let profilePaths: [String]
  let database: HostingDatabase
  private let now: @Sendable () -> UInt64
  private var verifications = 0

  /// `profileAliases` are further absolute paths for the same profile resource, such as an
  /// application's own well-known path. `":memory:"` opens a database that the host removes
  /// when it shuts down.
  public init(configuration: DiemProfileHostingConfiguration, databasePath: String,
    profileAliases: [String] = [],
    now: @escaping @Sendable () -> UInt64 = { UInt64(max(0, Date().timeIntervalSince1970)) }
  ) async throws {
    for alias in profileAliases where !alias.hasPrefix("/") || alias.hasPrefix("/.well-known/diem/hosting") {
      throw ConfigurationError.invalidValue("profile alias \(alias)", "an absolute path outside the hosting API")
    }
    self.configuration = configuration
    profilePaths = [Self.profilePath] + profileAliases.filter { $0 != Self.profilePath }
    self.now = now
    database = try await HostingDatabase(path: databasePath)
  }

  public nonisolated func middleware<Context: RequestContext>() -> ProfileHostingMiddleware<Context> {
    ProfileHostingMiddleware(hosting: self)
  }

  /// Closes the database; later requests are refused as `busy`. Calling it again does nothing.
  public func shutdown() async { await database.shutdown() }

  nonisolated var policy: HostingJSON.Policy { .init(configuration) }

  func profile(label: String) async throws -> Data? {
    try await database.profile(label: label, now: now(), grace: configuration.claimGraceAfterExpiry)
  }

  func hasProfile(label: String) async throws -> Bool {
    try await database.hasProfile(label: label, now: now(), grace: configuration.claimGraceAfterExpiry)
  }

  func publish(_ bytes: [UInt8], label: String, proof: String?) async throws -> HostingReceipt {
    let time = now()
    let profile: ProfileRecord
    do {
      profile = try ProfileRecord(encoding: bytes)
    } catch {
      throw HostingProblem(.invalidProfile, status: 422,
        detail: "The profile is malformed, invalid or not currently valid")
    }
    try checkTimes(profile, at: time)
    if let existing = try await database.preflight(profile, label: label, proof: proof,
      configuration: configuration, now: time) {
      return existing
    }
    try await verify(at: time, as: invalidProfile) { backend in
      try await profile.verify(using: backend, at: time)
    }
    return try await database.publish(profile, label: label, proof: proof, configuration: configuration, now: time)
  }

  /// Publishes the successor's profile and moves the predecessor's names at this host to it.
  func transfer(_ bytes: [UInt8], label: String, proof: String?) async throws -> HostingReceipt {
    let time = now()
    let body: HostingSuccession
    do { body = try HostingSuccession(encoding: bytes) } catch { throw HostingResponses.invalidSuccession }
    guard !body.succession.successor.key.algorithm.isLegacy else { throw HostingResponses.invalidSuccession }
    try checkTimes(body.profile, at: time)
    if let existing = try await database.preflightTransfer(body, label: label, proof: proof,
      configuration: configuration, now: time) {
      return existing
    }
    try await verify(at: time, as: HostingResponses.invalidSuccession) { backend in
      try await body.succession.verify(using: backend)
    }
    try await verify(at: time, as: invalidProfile) { backend in
      try await body.profile.verify(using: backend, at: time)
    }
    return try await database.transfer(body, label: label, proof: proof, configuration: configuration, now: time)
  }

  private var invalidProfile: HostingProblem {
    HostingProblem(.invalidProfile, status: 422, detail: "The profile is malformed, invalid or not currently valid")
  }

  private func checkTimes(_ profile: ProfileRecord, at time: UInt64) throws {
    guard profile.validity.contains(time),
      profile.devices.allSatisfy({ $0.validity.contains(time) })
    else { throw invalidProfile }
    guard let maxLifetime = UInt64(exactly: configuration.maxProfileLifetime),
      profile.validity.expiresAt - time <= maxLifetime
    else {
      throw HostingProblem(.invalidProfile, status: 422,
        detail: "The profile expires beyond the host's maximum lifetime")
    }
  }

  /// Runs `check` off the actor, at most 8 at once; any failure becomes `problem`.
  private func verify(at time: UInt64, as problem: HostingProblem,
    _ check: @escaping @Sendable (SwiftCryptoBackend) async throws -> Void
  ) async throws {
    guard verifications < 8 else {
      throw HostingProblem(.busy, status: 503, detail: "Signature verification is busy")
    }
    verifications += 1
    defer { verifications -= 1 }
    do {
      try await Task.detached(priority: .userInitiated) {
        try await check(SwiftCryptoBackend())
      }.value
    } catch {
      throw problem
    }
  }

  func name(_ label: String) async throws -> HostingJSON.Name {
    let label = configuration.normalizedLabel(label) ?? label
    guard configuration.validLabel(label) else { return .init(label: label, status: "invalid") }
    let claimed = try await database.hasProfile(label: label, now: now(), grace: configuration.claimGraceAfterExpiry)
    return .init(label: label, status: claimed ? "claimed" : "available",
      requiredBits: configuration.proofOfWork.requiredBits(label: label))
  }
}

/// What an accepted publication answers: the identity, its revision and its hosted names.
struct HostingReceipt: Sendable {
  let identity: Data
  let revision: UInt64
  let domains: [String]
}
#endif
