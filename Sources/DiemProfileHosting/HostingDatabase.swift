#if ProfileHostingServer
import Diem
import DiemProfileHostingClient
import FluentKit
import FluentSQL
import FluentSQLiteDriver
import Logging
import NIOCore
import NIOPosix

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

actor HostingDatabase {
  private let eventLoop: any EventLoop
  private let databases: Databases
  private let logger = Logger(label: "diem.profile-hosting")
  private let ephemeralFile: String?
  private var closed = false
  /// Thrown just before a transfer commits, after its writes. For tests.
  private var commitFault: (@Sendable () throws -> Void)?

  init(path: String) async throws {
    eventLoop = MultiThreadedEventLoopGroup.singleton.next()
    databases = Databases(threadPool: .singleton, on: eventLoop)
    ephemeralFile = path == ":memory:"
      ? FileManager.default.temporaryDirectory.appendingPathComponent("diem-hosting-\(UUID()).sqlite").path : nil
    databases.use(.sqlite(.file(ephemeralFile ?? path)), as: .sqlite)
    let migrations = Migrations()
    migrations.add(CreateHostingTables())
    migrations.add(CreateHostingSuccessions())
    let migrator = Migrator(databases: databases, migrations: migrations, logger: logger, on: eventLoop)
    do {
      let sql = try database() as! any SQLDatabase
      // Bounded lock wait: sqlite-nio's default retries forever without sleeping.
      // The pool holds exactly one never-pruned connection, so one pragma covers
      // it; a pool that opens more must apply it to each.
      try await sql.raw("PRAGMA busy_timeout = 5000").run()
      try await sql.raw("PRAGMA journal_mode = WAL").run()
      try await sql.raw("PRAGMA synchronous = FULL").run()
      try await migrator.setupIfNeeded().get()
      try await migrator.prepareBatch().get()
    } catch {
      await databases.shutdownAsync()
      throw error
    }
  }

  /// The lock wait, in milliseconds, in force on the store's connection.
  func busyTimeoutMilliseconds() async throws -> Int? {
    try await (database() as! any SQLDatabase).raw("PRAGMA busy_timeout").first()?
      .decode(column: "timeout", as: Int.self)
  }

  /// Overwrites a stored profile's bytes verbatim, as a row another Diem version wrote
  /// would hold them. For tests.
  func overwriteEncoding(identity: Data, with encoding: Data) async throws {
    try await (database() as! any SQLDatabase).raw(
      "UPDATE hosting_profiles SET encoding = \(bind: encoding) WHERE identity = \(bind: identity)").run()
  }

  /// Makes every later transfer fail after its writes and before it commits. For tests.
  func failTransfersBeforeCommit(_ fault: (@Sendable () throws -> Void)?) { commitFault = fault }

  /// Every row of the claim, profile, update and succession tables, in a stable order. For tests.
  func snapshot() async throws -> [String] {
    let sql = try database() as! any SQLDatabase
    var rows: [String] = []
    for (table, order) in [("hosting_claims", "label"), ("hosting_profiles", "identity"),
      ("hosting_updates", "identity, accepted"), ("hosting_successions", "predecessor")] {
      for row in try await sql.raw("SELECT * FROM \(ident: table) ORDER BY \(unsafeRaw: order)").all() {
        let values = try row.allColumns.map { column -> String in
          if let data = try? row.decode(column: column, as: Data.self) { return data.base64EncodedString() }
          if let text = try? row.decode(column: column, as: String.self) { return text }
          return String(try row.decode(column: column, as: Int64.self))
        }
        rows.append(table + ": " + values.joined(separator: " "))
      }
    }
    return rows
  }

  func shutdown() async {
    guard !closed else { return }
    closed = true
    await databases.shutdownAsync()
    removeEphemeralFile()
  }

  private nonisolated func removeEphemeralFile() {
    guard let ephemeralFile else { return }
    for suffix in ["", "-wal", "-shm", "-journal"] {
      try? FileManager.default.removeItem(atPath: ephemeralFile + suffix)
    }
  }

  deinit { removeEphemeralFile() }

  private func database() throws -> any Database {
    guard !closed, let db = databases.database(.sqlite, logger: logger, on: eventLoop) else {
      throw HostingProblem(.busy, status: 503, detail: "The hosting database is closed")
    }
    return db
  }

  func profile(label: String, now: UInt64, grace: Int) async throws -> Data? {
    guard let expiryFloor = Self.expiryFloor(now: now, grace: grace) else { return nil }
    let sql = try database() as! any SQLDatabase
    return try await sql.raw("""
      SELECT p.encoding FROM hosting_profiles p JOIN hosting_claims c ON c.identity = p.identity
      WHERE c.label = \(bind: label) AND p.expires >= \(bind: expiryFloor)
      """).first()?.decode(column: "encoding", as: Data.self)
  }

  func hasProfile(label: String, now: UInt64, grace: Int) async throws -> Bool {
    guard let expiryFloor = Self.expiryFloor(now: now, grace: grace) else { return false }
    let sql = try database() as! any SQLDatabase
    return try await sql.raw("""
      SELECT 1 FROM hosting_profiles p JOIN hosting_claims c ON c.identity = p.identity
      WHERE c.label = \(bind: label) AND p.expires >= \(bind: expiryFloor) LIMIT 1
      """).first() != nil
  }

  private static func expiryFloor(now: UInt64, grace: Int) -> Int64? {
    guard let grace = UInt64(exactly: grace) else { return nil }
    let threshold = now > grace ? now - grace : 0
    return Int64(exactly: threshold)
  }

  private static func retryAfterSeconds(nowSigned: Int64, oldest: Int64) -> UInt64 {
    let (elapsed, overflow) = nowSigned > oldest
      ? nowSigned.subtractingReportingOverflow(oldest)
      : (partialValue: Int64(0), overflow: false)
    guard !overflow, elapsed < 3600 else { return 1 }
    return UInt64(max(1, 3600 - elapsed))
  }

  private struct PreparedPublish: Sendable {
    let labels: [String]
    let suffix: String
    let identity: Data
    let encoding: Data
    let digest: Data
    let expiryFloor: Int64
    let nowSigned: Int64
    let answer: HostingReceipt
  }

  /// A transfer's request label need not be listed: it names the predecessor's claim.
  private static func prepare(_ profile: ProfileRecord, label: String,
    configuration c: DiemProfileHostingConfiguration, now: UInt64, transfer: Bool = false
  ) throws -> PreparedPublish {
    guard profile.validity.contains(now),
      profile.devices.allSatisfy({ $0.validity.contains(now) })
    else {
      throw HostingProblem(.invalidProfile, status: 422,
        detail: "The profile is malformed, invalid or not currently valid")
    }
    guard let maxLifetime = UInt64(exactly: c.maxProfileLifetime),
      profile.validity.expiresAt - now <= maxLifetime
    else {
      throw HostingProblem(.invalidProfile, status: 422,
        detail: "The profile expires beyond the host's maximum lifetime")
    }
    let suffix = "." + c.domain
    let labels = profile.domains.map(\.name).filter { $0.hasSuffix(suffix) }
      .map { String($0.dropLast(suffix.count)) }.sorted()
    guard transfer || profile.serves(label + suffix) || labels.isEmpty else {
      throw HostingProblem(.hostNotListed, status: 422, detail: "The profile does not list the request host")
    }
    let invalid = labels.filter { !c.validLabel($0) }
    guard invalid.isEmpty else {
      throw HostingProblem(.invalidLabel, status: 422, detail: "Hosted names must be valid single labels",
        // A deeper name has no single label to report; clients refuse non-label entries.
        labels: invalid.filter { c.normalizedLabel($0) == $0 }.map { .init(label: $0, reason: "invalid-label") })
    }
    guard labels.count <= c.maxClaimsPerIdentity else {
      throw HostingProblem(.tooManyClaims, status: 403, detail: "The profile exceeds the claim limit")
    }
    guard let expiryFloor = Self.expiryFloor(now: now, grace: c.claimGraceAfterExpiry),
      let nowSigned = Int64(exactly: now)
    else {
      throw HostingProblem(.invalidProfile, status: 422,
        detail: "The profile is malformed, invalid or not currently valid")
    }
    let identity = Data(profile.id.bytes)
    return PreparedPublish(
      labels: labels,
      suffix: suffix,
      identity: identity,
      encoding: Data(profile.encoding),
      digest: Data(profile.digest.bytes),
      expiryFloor: expiryFloor,
      nowSigned: nowSigned,
      answer: HostingReceipt(identity: identity, revision: profile.revision,
        domains: labels.map { $0 + suffix })
    )
  }

  /// Returns `true` when `row` already holds this exact profile (an idempotent no-op retry).
  private static func checkStoredProfile(_ row: any SQLRow, profile: ProfileRecord,
    digest: Data, encoding: Data
  ) throws -> Bool {
    let stored = try row.decode(column: "encoding", as: Data.self)
    if try row.decode(column: "digest", as: Data.self) == digest, stored == encoding {
      return true
    }
    let revision = UInt64(try row.decode(column: "revision", as: String.self))
    let generation = UInt64(try row.decode(column: "generation", as: String.self))
    let advances = revision.map { profile.revision > $0 } == true
      && generation.map { profile.generation >= $0 } == true
    // A stored encoding this Diem cannot decode sets no floor: the verified profile
    // of the same identity replaces it as a newer revision would.
    guard advances || (try? ProfileRecord(encoding: Array(stored))) == nil else {
      throw HostingProblem(.staleRevision, status: 409,
        detail: "Revision must increase and device generation must not decrease")
    }
    return false
  }

  private static func validateProof(_ proof: String?, profile: ProfileRecord, labels: [String],
    held: [String], configuration c: DiemProfileHostingConfiguration
  ) throws {
    let proofs = parseProof(proof, limit: c.maxClaimsPerIdentity)
    let pow = c.proofOfWork
    let needed = labels.filter { !held.contains($0) && pow.requiredBits(label: $0) != 0 }
    let missing = needed.filter {
      !pow.isValid(nonce: proofs?[$0] ?? [], domain: c.domain, label: $0, identityID: profile.id)
    }
    guard proofs != nil, missing.isEmpty else {
      throw HostingProblem(.proofRequired, status: 403, detail: "Supply a valid proof for each new name",
        labels: (proofs == nil ? needed : missing).map {
          .init(label: $0, reason: "proof-required", requiredBits: pow.requiredBits(label: $0).map(Int64.init))
        })
    }
  }

  /// Read-only checks before signature verification. Mutates no tables and returns a receipt
  /// only for an exact idempotent retry of a profile already stored.
  func preflight(_ profile: ProfileRecord, label: String, proof: String?,
    configuration c: DiemProfileHostingConfiguration, now: UInt64
  ) async throws -> HostingReceipt? {
    let p = try Self.prepare(profile, label: label, configuration: c, now: now)
    return try await database().withConnection { db in
      let sql = db as! any SQLDatabase
      try await Self.refuseSucceeded(p.identity, on: sql)
      try HostingResponses.requireCurrentAlgorithms(profile, at: now)
      let held = try await sql.raw("""
        SELECT c.label FROM hosting_claims c JOIN hosting_profiles p ON p.identity = c.identity
        WHERE c.identity = \(bind: p.identity) AND p.expires >= \(bind: p.expiryFloor)
        """).all().map { try $0.decode(column: "label", as: String.self) }
      guard profile.serves(label + p.suffix) || (p.labels.isEmpty && held.contains(label)) else {
        throw HostingProblem(.hostNotListed, status: 422, detail: "The profile does not list the request host")
      }
      if let row = try await sql.raw("""
        SELECT revision, generation, digest, encoding FROM hosting_profiles
        WHERE identity = \(bind: p.identity) AND expires >= \(bind: p.expiryFloor)
        """).first(),
        try Self.checkStoredProfile(row, profile: profile, digest: p.digest, encoding: p.encoding) {
        return p.answer
      }
      var taken: [HostingProblem.Label] = []
      for name in p.labels {
        if let row = try await sql.raw("""
          SELECT c.identity FROM hosting_claims c JOIN hosting_profiles p ON p.identity = c.identity
          WHERE c.label = \(bind: name) AND p.expires >= \(bind: p.expiryFloor)
          """).first(),
          try row.decode(column: "identity", as: Data.self) != p.identity {
          taken.append(.init(label: name, reason: "name-taken"))
        }
      }
      guard taken.isEmpty else {
        throw HostingProblem(.nameTaken, status: 409, detail: "Names already held", labels: taken)
      }
      try Self.validateProof(proof, profile: profile, labels: p.labels, held: held, configuration: c)
      let cutoff = p.nowSigned - 3600
      let countRow = try await sql.raw("""
        SELECT COUNT(*) AS count, MIN(u.accepted) AS oldest
        FROM hosting_updates u JOIN hosting_profiles p ON p.identity = u.identity
        WHERE u.identity = \(bind: p.identity) AND p.expires >= \(bind: p.expiryFloor) AND u.accepted > \(bind: cutoff)
        """).first()!
      if try countRow.decode(column: "count", as: Int.self) >= c.maxUpdatesPerIdentityPerHour {
        let oldest = try countRow.decode(column: "oldest", as: Int64.self)
        throw HostingProblem(.rateLimited, status: 429, detail: "The hourly update limit has been reached",
          retryAfter: Self.retryAfterSeconds(nowSigned: p.nowSigned, oldest: oldest))
      }
      return nil
    }
  }

  func publish(_ profile: ProfileRecord, label: String, proof: String?,
    configuration c: DiemProfileHostingConfiguration, now: UInt64
  ) async throws -> HostingReceipt {
    let p = try Self.prepare(profile, label: label, configuration: c, now: now)
    // A fixed event-loop pool has one connection. IMMEDIATE also protects against
    // another process opening the same file; reads and writes share its snapshot.
    return try await database().withConnection { db in
      let sql = db as! any SQLDatabase
      try await sql.raw("BEGIN IMMEDIATE").run()
      do {
        try await Self.sweep(p, on: sql)
        try await Self.refuseSucceeded(p.identity, on: sql)
        try HostingResponses.requireCurrentAlgorithms(profile, at: now)
        let held = try await sql.raw("SELECT label FROM hosting_claims WHERE identity = \(bind: p.identity)").all()
          .map { try $0.decode(column: "label", as: String.self) }
        guard profile.serves(label + p.suffix) || (p.labels.isEmpty && held.contains(label)) else {
          throw HostingProblem(.hostNotListed, status: 422, detail: "The profile does not list the request host")
        }
        if let row = try await sql.raw("SELECT revision, generation, digest, encoding FROM hosting_profiles WHERE identity = \(bind: p.identity)").first(),
          try Self.checkStoredProfile(row, profile: profile, digest: p.digest, encoding: p.encoding) {
          try await sql.raw("COMMIT").run()
          return p.answer
        }
        var taken: [HostingProblem.Label] = []
        for name in p.labels {
          if let row = try await sql.raw("SELECT identity FROM hosting_claims WHERE label = \(bind: name)").first(),
            try row.decode(column: "identity", as: Data.self) != p.identity {
            taken.append(.init(label: name, reason: "name-taken"))
          }
        }
        guard taken.isEmpty else {
          throw HostingProblem(.nameTaken, status: 409, detail: "Names already held", labels: taken)
        }
        try Self.validateProof(proof, profile: profile, labels: p.labels, held: held, configuration: c)
        let cutoff = p.nowSigned - 3600
        try await sql.raw("DELETE FROM hosting_updates WHERE identity = \(bind: p.identity) AND accepted <= \(bind: cutoff)").run()
        let countRow = try await sql.raw("SELECT COUNT(*) AS count, MIN(accepted) AS oldest FROM hosting_updates WHERE identity = \(bind: p.identity)").first()!
        if try countRow.decode(column: "count", as: Int.self) >= c.maxUpdatesPerIdentityPerHour {
          let oldest = try countRow.decode(column: "oldest", as: Int64.self)
          throw HostingProblem(.rateLimited, status: 429, detail: "The hourly update limit has been reached",
            retryAfter: Self.retryAfterSeconds(nowSigned: p.nowSigned, oldest: oldest))
        }
        try await Self.store(profile, p, on: sql)
        try await sql.raw("COMMIT").run()
        return p.answer
      } catch {
        do { try await sql.raw("ROLLBACK").run() } catch {
          self.logger.warning("hosting rollback failed: \(error)")
        }
        throw error
      }
    }
  }

  /// Purges a bounded batch of expired profiles, the expired holders of `p`'s names and
  /// `p`'s own expired profile. Recorded successions are never purged.
  private static func sweep(_ p: PreparedPublish, on sql: any SQLDatabase) async throws {
    let stale = try await sql.raw("SELECT identity FROM hosting_profiles WHERE expires < \(bind: p.expiryFloor) ORDER BY expires LIMIT 16").all()
    for row in stale {
      try await Self.purge(try row.decode(column: "identity", as: Data.self), on: sql)
    }
    // Targeted lookups reclaim needed names even when the bounded sweep has a backlog.
    for name in p.labels {
      if let row = try await sql.raw("""
        SELECT p.identity FROM hosting_profiles p JOIN hosting_claims c ON c.identity = p.identity
        WHERE c.label = \(bind: name) AND p.expires < \(bind: p.expiryFloor)
        """).first() {
        try await Self.purge(try row.decode(column: "identity", as: Data.self), on: sql)
      }
    }
    if let row = try await sql.raw("SELECT expires FROM hosting_profiles WHERE identity = \(bind: p.identity)").first(),
      try row.decode(column: "expires", as: Int64.self) < p.expiryFloor {
      try await Self.purge(p.identity, on: sql)
    }
  }

  /// Refuses an identity this host recorded as a predecessor (finality).
  private static func refuseSucceeded(_ identity: Data, on sql: any SQLDatabase) async throws {
    if try await sql.raw("SELECT 1 FROM hosting_successions WHERE predecessor = \(bind: identity)").first() != nil {
      throw HostingResponses.identitySucceeded
    }
  }

  /// Every check of a transfer, on live rows only. Returns the receipt of an identical,
  /// already accepted transfer; mutates nothing.
  private static func checkTransfer(_ body: HostingSuccession, _ p: PreparedPublish, label: String,
    proof: String?, configuration c: DiemProfileHostingConfiguration, now: UInt64, on sql: any SQLDatabase
  ) async throws -> HostingReceipt? {
    let profile = body.profile
    let predecessor = Data(body.succession.predecessor.id.bytes)
    let recorded = try await sql.raw(
      "SELECT successor FROM hosting_successions WHERE predecessor = \(bind: predecessor)").first()
    if let recorded, try recorded.decode(column: "successor", as: Data.self) == p.identity,
      let row = try await sql.raw("""
        SELECT digest, encoding FROM hosting_profiles
        WHERE identity = \(bind: p.identity) AND expires >= \(bind: p.expiryFloor)
        """).first(),
      try row.decode(column: "digest", as: Data.self) == p.digest,
      try row.decode(column: "encoding", as: Data.self) == p.encoding {
      return p.answer
    }
    guard recorded == nil else { throw HostingResponses.identitySucceeded }
    try await refuseSucceeded(p.identity, on: sql)
    guard try await sql.raw("""
      SELECT 1 FROM hosting_claims c JOIN hosting_profiles p ON p.identity = c.identity
      WHERE c.label = \(bind: label) AND c.identity = \(bind: predecessor) AND p.expires >= \(bind: p.expiryFloor)
      """).first() != nil else {
      throw HostingProblem(.invalidSuccession, status: 422,
        detail: "The predecessor holds no live profile at the request host")
    }
    if LegacyCutoff.isClosed(at: now), body.succession.predecessor.key.algorithm.isLegacy {
      throw HostingResponses.successionClosed
    }
    try HostingResponses.requireCurrentAlgorithms(profile, at: now)
    if let row = try await sql.raw("""
      SELECT revision, generation, digest, encoding FROM hosting_profiles
      WHERE identity = \(bind: p.identity) AND expires >= \(bind: p.expiryFloor)
      """).first(),
      try checkStoredProfile(row, profile: profile, digest: p.digest, encoding: p.encoding) {
      throw HostingProblem(.staleRevision, status: 409,
        detail: "Revision must increase and device generation must not decrease")
    }
    var held: [String] = []
    var taken: [HostingProblem.Label] = []
    for name in p.labels {
      guard let row = try await sql.raw("""
        SELECT c.identity FROM hosting_claims c JOIN hosting_profiles p ON p.identity = c.identity
        WHERE c.label = \(bind: name) AND p.expires >= \(bind: p.expiryFloor)
        """).first() else { continue }
      let holder = try row.decode(column: "identity", as: Data.self)
      if holder == predecessor || holder == p.identity { held.append(name) }
      else { taken.append(.init(label: name, reason: "name-taken")) }
    }
    guard taken.isEmpty else {
      throw HostingProblem(.nameTaken, status: 409, detail: "Names already held", labels: taken)
    }
    try validateProof(proof, profile: profile, labels: p.labels, held: held, configuration: c)
    // The predecessor's updates count too, and the commit carries them to the successor,
    // so a chain of successions shares one identity's hourly limit.
    let countRow = try await sql.raw("""
      SELECT COUNT(*) AS count, MIN(u.accepted) AS oldest
      FROM hosting_updates u JOIN hosting_profiles p ON p.identity = u.identity
      WHERE u.identity IN (\(bind: p.identity), \(bind: predecessor)) AND p.expires >= \(bind: p.expiryFloor)
        AND u.accepted > \(bind: p.nowSigned - 3600)
      """).first()!
    if try countRow.decode(column: "count", as: Int.self) >= c.maxUpdatesPerIdentityPerHour {
      let oldest = try countRow.decode(column: "oldest", as: Int64.self)
      throw HostingProblem(.rateLimited, status: 429, detail: "The hourly update limit has been reached",
        retryAfter: retryAfterSeconds(nowSigned: p.nowSigned, oldest: oldest))
    }
    return nil
  }

  /// Read-only transfer checks before signature verification; a receipt only for an
  /// identical, already accepted transfer.
  func preflightTransfer(_ body: HostingSuccession, label: String, proof: String?,
    configuration c: DiemProfileHostingConfiguration, now: UInt64
  ) async throws -> HostingReceipt? {
    let p = try Self.prepare(body.profile, label: label, configuration: c, now: now, transfer: true)
    return try await database().withConnection { db in
      try await Self.checkTransfer(body, p, label: label, proof: proof, configuration: c, now: now,
        on: db as! any SQLDatabase)
    }
  }

  /// Re-runs every transfer check and, in one transaction, moves the predecessor's names
  /// to the successor: the predecessor's claims, profile and updates are deleted, the
  /// succession is recorded, and the successor's profile and claims are stored. The
  /// predecessor's updates in the past hour move to the successor, which keeps the hourly
  /// limit across a chain of successions.
  func transfer(_ body: HostingSuccession, label: String, proof: String?,
    configuration c: DiemProfileHostingConfiguration, now: UInt64
  ) async throws -> HostingReceipt {
    let profile = body.profile
    let p = try Self.prepare(profile, label: label, configuration: c, now: now, transfer: true)
    let predecessor = Data(body.succession.predecessor.id.bytes)
    let fault = commitFault
    return try await database().withConnection { db in
      let sql = db as! any SQLDatabase
      try await sql.raw("BEGIN IMMEDIATE").run()
      do {
        try await Self.sweep(p, on: sql)
        if let answer = try await Self.checkTransfer(body, p, label: label, proof: proof,
          configuration: c, now: now, on: sql) {
          try await sql.raw("COMMIT").run()
          return answer
        }
        let inherited = try await sql.raw("""
          SELECT accepted FROM hosting_updates
          WHERE identity = \(bind: predecessor) AND accepted > \(bind: p.nowSigned - 3600)
          """).all().map { try $0.decode(column: "accepted", as: Int64.self) }
        try await Self.purge(predecessor, on: sql)
        try await sql.raw("""
          INSERT INTO hosting_successions (predecessor, successor, accepted)
          VALUES (\(bind: predecessor), \(bind: p.identity), \(bind: p.nowSigned))
          """).run()
        try await sql.raw("DELETE FROM hosting_updates WHERE identity = \(bind: p.identity) AND accepted <= \(bind: p.nowSigned - 3600)").run()
        try await Self.store(profile, p, on: sql)
        for accepted in inherited {
          try await sql.raw("INSERT INTO hosting_updates (identity, accepted) VALUES (\(bind: p.identity), \(bind: accepted))").run()
        }
        try fault?()
        try await sql.raw("COMMIT").run()
        return p.answer
      } catch {
        do { try await sql.raw("ROLLBACK").run() } catch {
          self.logger.warning("hosting rollback failed: \(error)")
        }
        throw error
      }
    }
  }

  /// Stores `profile` with its claims and one update row.
  private static func store(_ profile: ProfileRecord, _ p: PreparedPublish, on sql: any SQLDatabase) async throws {
    try await sql.raw("""
      INSERT INTO hosting_profiles (identity, revision, generation, expires, digest, encoding)
      VALUES (\(bind: p.identity), \(bind: String(profile.revision)), \(bind: String(profile.generation)),
        \(bind: Int64(clamping: profile.validity.expiresAt)), \(bind: p.digest), \(bind: p.encoding))
      ON CONFLICT(identity) DO UPDATE SET revision = excluded.revision, generation = excluded.generation,
        expires = excluded.expires, digest = excluded.digest, encoding = excluded.encoding
      """).run()
    try await sql.raw("DELETE FROM hosting_claims WHERE identity = \(bind: p.identity)").run()
    for name in p.labels {
      try await sql.raw("INSERT INTO hosting_claims (label, identity) VALUES (\(bind: name), \(bind: p.identity))").run()
    }
    try await sql.raw("INSERT INTO hosting_updates (identity, accepted) VALUES (\(bind: p.identity), \(bind: p.nowSigned))").run()
  }

  private static func purge(_ identity: Data, on sql: any SQLDatabase) async throws {
    try await sql.raw("DELETE FROM hosting_claims WHERE identity = \(bind: identity)").run()
    try await sql.raw("DELETE FROM hosting_updates WHERE identity = \(bind: identity)").run()
    try await sql.raw("DELETE FROM hosting_profiles WHERE identity = \(bind: identity)").run()
  }
}

/// The recorded successions: each predecessor's identity ID, its successor's, and when the
/// transfer was accepted. The expiry purge never deletes these rows.
struct CreateHostingSuccessions: AsyncMigration {
  var name: String { "DiemProfileHosting.CreateHostingSuccessions" }

  func prepare(on database: any Database) async throws {
    try await (database as! any SQLDatabase).raw("""
      CREATE TABLE hosting_successions (predecessor BLOB PRIMARY KEY NOT NULL CHECK(length(predecessor) = 32),
        successor BLOB NOT NULL, accepted INTEGER NOT NULL)
      """).run()
  }

  func revert(on database: any Database) async throws {
    try await (database as! any SQLDatabase).raw("DROP TABLE hosting_successions").run()
  }
}

struct CreateHostingTables: AsyncMigration {
  // Fluent records applied migrations by name; this one predates the move into diem.
  var name: String { "DiemProfileHosting.CreateHostingTables" }

  func prepare(on database: any Database) async throws {
    let sql = database as! any SQLDatabase
    try await sql.raw("""
      CREATE TABLE hosting_profiles (identity BLOB PRIMARY KEY NOT NULL CHECK(length(identity) = 32),
        revision TEXT NOT NULL, generation TEXT NOT NULL, expires INTEGER NOT NULL,
        digest BLOB NOT NULL, encoding BLOB NOT NULL)
      """).run()
    try await sql.raw("CREATE INDEX hosting_expiry ON hosting_profiles(expires)").run()
    try await sql.raw("CREATE TABLE hosting_claims (label TEXT PRIMARY KEY NOT NULL, identity BLOB NOT NULL REFERENCES hosting_profiles(identity))").run()
    try await sql.raw("CREATE INDEX hosting_holder ON hosting_claims(identity)").run()
    try await sql.raw("CREATE TABLE hosting_updates (identity BLOB NOT NULL REFERENCES hosting_profiles(identity), accepted INTEGER NOT NULL)").run()
    try await sql.raw("CREATE INDEX hosting_update_window ON hosting_updates(identity, accepted)").run()
  }

  func revert(on database: any Database) async throws {
    let sql = database as! any SQLDatabase
    for table in ["hosting_updates", "hosting_claims", "hosting_profiles"] {
      try await sql.raw("DROP TABLE \(ident: table)").run()
    }
  }
}
#endif
