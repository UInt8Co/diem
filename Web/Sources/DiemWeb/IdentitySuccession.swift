import JavaScriptKit

/// A verified ``IdentitySuccession``: both identity IDs (lowercase hex) and Diem encodings.
@JS public struct IdentitySuccessionInfo {
  public let predecessor: String
  public let successor: String
  public let predecessorKey: [UInt8]
  public let successorKey: [UInt8]

  public init(predecessor: String, successor: String, predecessorKey: [UInt8], successorKey: [UInt8]) {
    self.predecessor = predecessor; self.successor = successor
    self.predecessorKey = predecessorKey; self.successorKey = successorKey
  }
}

/// Decodes and verifies an identity succession with `crypto.verify` (both signatures, the
/// fresh policy). The record carries no authority: the application decides whether it
/// accepts the successor, and whether it refuses legacy predecessors from the legacy cutoff.
@JS public func verifyIdentitySuccession(encoding: [UInt8], crypto: JSObject)
  async throws(JSException) -> IdentitySuccessionInfo {
  do {
    let succession = try await IdentitySuccession(verifying: encoding,
      using: BrowserBackend(now: 0, crypto: crypto))
    return IdentitySuccessionInfo(predecessor: succession.predecessor.id.description,
      successor: succession.successor.id.description,
      predecessorKey: succession.predecessor.key.encoding, successorKey: succession.successor.key.encoding)
  } catch { throw JSException(message: bridgeError(error)) }
}
