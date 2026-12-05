#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Compares two byte spans in constant time with respect to their contents.
public func constantTimeEqual(_ lhs: Span<UInt8>, _ rhs: Span<UInt8>) -> Bool {
  guard lhs.count == rhs.count else { return false }
  var difference: UInt8 = 0
  for index in lhs.indices {
    difference |= lhs[index] ^ rhs[index]
  }
  return difference == 0
}

/// Compares two byte arrays in constant time with respect to their contents.
public func constantTimeEqual(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
  lhs.withSpan { lhs in rhs.withSpan { rhs in constantTimeEqual(lhs, rhs) } }
}

/// Overwrites `span` with zeros in a way the compiler cannot eliminate as a dead store.
@inline(never)
func zeroize(_ span: inout MutableSpan<UInt8>) {
  span.withUnsafeMutableBytes { buffer in
    guard let base = buffer.baseAddress, buffer.count > 0 else { return }
    #if canImport(Darwin)
    _ = memset_s(base, buffer.count, 0, buffer.count)
    #elseif canImport(Glibc)
    explicit_bzero(base, buffer.count)
    #else
    for i in 0..<buffer.count {
      base.storeBytes(of: UInt8(0), toByteOffset: i, as: UInt8.self)
    }
    zeroizeBarrier(base, buffer.count)
    #endif
  }
}

#if !canImport(Darwin) && !canImport(Glibc)
@inline(never)
private func zeroizeBarrier(_ pointer: UnsafeMutableRawPointer, _ count: Int) {
  _ = (pointer, count)
}
#endif

/// Overwrites a byte array's backing buffer in-place when uniquely referenced, then clears it.
func zeroize(_ bytes: inout [UInt8]) {
  bytes.withMutableSpan { zeroize(&$0) }
  bytes.removeAll(keepingCapacity: false)
}

// `Array.span` and `Array.mutableSpan` need the macOS/iOS 26 runtime; these borrow the same
// spans on every deployment target Diem declares.
extension Array {
  /// Borrows the elements as a read-only `Span` without copying.
  func withSpan<R, E: Error>(_ body: (Span<Element>) throws(E) -> R) throws(E) -> R {
    try withUnsafeBufferPointer { buffer throws(E) in try body(Span(_unsafeElements: buffer)) }
  }

  /// Borrows the elements as a `MutableSpan`, first making the buffer uniquely referenced.
  mutating func withMutableSpan<R, E: Error>(
    _ body: (inout MutableSpan<Element>) throws(E) -> R
  ) throws(E) -> R {
    try withUnsafeMutableBufferPointer { buffer throws(E) in
      var span = MutableSpan(_unsafeElements: buffer)
      return try body(&span)
    }
  }
}

private func copySpan(_ span: Span<UInt8>) -> [UInt8] {
  var copy: [UInt8] = []
  copy.reserveCapacity(span.count)
  for i in span.indices {
    copy.append(span[i])
  }
  return copy
}

/// Variable-length byte storage that owns a uniquely referenced buffer and scrubs it
/// in-place on `deinit`.
///
/// Immutable after initialization until deallocation, so sharing references across
/// concurrency domains is safe.
final class SecureBytes: @unchecked Sendable {
  private var storage: [UInt8]

  init(_ source: Span<UInt8>) {
    storage = copySpan(source)
  }

  init(_ source: [UInt8]) {
    storage = source.withSpan(copySpan)
  }

  /// A fresh copy of the stored bytes; never aliases `storage`.
  var bytes: [UInt8] {
    withSpan(copySpan)
  }

  /// Borrows the stored bytes as a read-only `Span` without copying.
  func withSpan<R>(_ body: (Span<UInt8>) throws -> R) rethrows -> R {
    try storage.withUnsafeBufferPointer { buffer in
      try body(Span(_unsafeElements: buffer))
    }
  }

  deinit {
    zeroize(&storage)
  }
}
