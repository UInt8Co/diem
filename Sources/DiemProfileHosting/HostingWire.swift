#if ProfileHostingServer
import Diem
import DiemProfileHostingClient
import HTTPTypes
import Hummingbird
import NIOCore

#if canImport(FoundationEssentials)
  import FoundationEssentials
#else
  import Foundation
#endif

/// The JSON documents that `DiemProfileHostingClient` parses.
enum HostingJSON {
  struct Policy: Encodable {
    struct ProofOfWork: Encodable {
      var algorithm = "sha256-leading-zero-bits-v1"
      let baseBits: Int
      let bitsPerShorterCharacter: Int
      let referenceLength: Int
    }

    let domain: String
    let labelPattern: String
    let maxClaimsPerIdentity: Int
    let maxUpdatesPerIdentityPerHour: Int
    let claimGraceAfterExpiry: Int
    let maxProfileLifetime: Int
    let proofOfWork: ProofOfWork
    /// Transfers on identity succession are accepted at every child name.
    var succession = true

    init(_ c: DiemProfileHostingConfiguration) {
      domain = c.domain
      labelPattern = c.labelPattern
      maxClaimsPerIdentity = c.maxClaimsPerIdentity
      maxUpdatesPerIdentityPerHour = c.maxUpdatesPerIdentityPerHour
      claimGraceAfterExpiry = c.claimGraceAfterExpiry
      maxProfileLifetime = c.maxProfileLifetime
      proofOfWork = .init(baseBits: c.proofOfWork.baseBits,
        bitsPerShorterCharacter: c.proofOfWork.bitsPerShorterCharacter,
        referenceLength: c.proofOfWork.referenceLength)
    }
  }

  struct Name: Encodable {
    let label: String
    let status: String
    var requiredBits: Int? = nil
  }

  struct Published: Encodable {
    let identity: String
    let revision: UInt64
    let domains: [String]
  }

  struct Problem: Encodable {
    struct Label: Encodable {
      let label: String
      let reason: String
      let requiredBits: Int64?
    }

    let type: String
    let title: String
    let status: Int
    let detail: String
    let labels: [Label]?
  }

  static func response(_ body: some Encodable, status: HTTPResponse.Status = .ok,
    contentType: String = "application/json"
  ) throws -> Response {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return Response(status: status, headers: [.contentType: contentType],
      body: .init(byteBuffer: ByteBuffer(bytes: try encoder.encode(body))))
  }
}

/// Wire responses for hosts that also answer their own apex outside ``DiemProfileHosting``.
public enum HostingResponses {
  public static func claimedName(label: String) throws -> Response {
    try HostingJSON.response(HostingJSON.Name(label: label, status: "claimed"))
  }

  public static func published(identity: Data, revision: UInt64, domains: [String]) throws -> Response {
    try HostingJSON.response(HostingJSON.Published(identity: Base64URL.encode(identity), revision: revision,
      domains: domains))
  }

  /// 422: an undecodable or unverifiable transfer, a legacy successor, or a predecessor
  /// with no live profile at the request's name.
  public static let invalidSuccession = HostingProblem(.invalidSuccession, status: 422,
    detail: "The succession is malformed, invalid or has no live predecessor here")
  /// 403: a transfer from a legacy predecessor at or after ``Diem/LegacyCutoff``.
  public static let successionClosed = HostingProblem(.successionClosed, status: 403,
    detail: "Transfers from legacy identities closed at the cutoff")
  /// 409: a publication or transfer by an identity recorded as a predecessor.
  public static let identitySucceeded = HostingProblem(.identitySucceeded, status: 409,
    detail: "The identity has been succeeded")
  /// 422: from ``Diem/LegacyCutoff``, a profile whose identity key or signing device key is legacy.
  public static let legacyAlgorithm = HostingProblem(.legacyAlgorithm, status: 422,
    detail: "Legacy identity and device keys are refused from the cutoff")

  /// Throws ``legacyAlgorithm`` when `time` is at or after ``Diem/LegacyCutoff`` and
  /// `profile`'s identity key or signing device key is legacy. Stored legacy profiles are
  /// still served; only new publications and transfers are refused.
  public static func requireCurrentAlgorithms(_ profile: ProfileRecord, at time: UInt64) throws {
    guard LegacyCutoff.isClosed(at: time) else { return }
    if profile.identityKey.key.algorithm.isLegacy || profile.signer.key.algorithm.isLegacy {
      throw legacyAlgorithm
    }
  }
}

extension HostingProblem {
  /// The `application/problem+json` document, with Retry-After when the problem has one.
  public func response() throws -> Response {
    let body = HostingJSON.Problem(type: type, title: title, status: status, detail: detail,
      labels: labels.isEmpty ? nil : labels.map {
        .init(label: $0.label, reason: $0.reason, requiredBits: $0.requiredBits)
      })
    var response = try HostingJSON.response(body, status: .init(code: status),
      contentType: "application/problem+json")
    if let retryAfter { response.headers[.retryAfter] = String(retryAfter) }
    return response
  }
}

/// Proof header checks for hosts that accept publication of their own apex identity.
public enum HostingProofHeader {
  /// Throws `proof-required` for a malformed header; any well-formed one is accepted.
  public static func validateForApex(_ header: String?) throws {
    guard parseProof(header, limit: Int.max, allowApex: true) != nil else {
      throw HostingProblem(.proofRequired, status: 403, detail: "Supply a valid proof for each new name")
    }
  }
}

/// An absent header proves nothing; a malformed one is nil. Child-name hosts refuse `@`.
func parseProof(_ header: String?, limit: Int, allowApex: Bool = false) -> [String: [UInt8]]? {
  guard let header else { return [:] }
  guard let proofs = hostingProofs(fromHeader: header, limit: limit),
    allowApex || proofs["@"] == nil
  else { return nil }
  return proofs
}
#endif
