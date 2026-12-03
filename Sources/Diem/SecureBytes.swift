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
  var span = bytes.mutableSpan
  zeroize(&span)
  _ = consume span
  bytes.removeAll(keepingCapacity: false)
}

private func copySpan(_ span: Span<UInt8>) -> [UInt8] {
  var copy: [UInt8] = []
  copy.reserveCapacity(span.count)
  for i in span.indices {
    copy.append(span[i])
  }
  return copy
}

/// Fixed-size inline byte storage that scrubs its memory in-place on `deinit`.
///
/// Immutable after initialization until deallocation, so sharing references across
/// concurrency domains is safe.
final class SecureFixedBytes<let count: Int>: @unchecked Sendable {
  private var storage: InlineArray<count, UInt8>

  init(_ source: Span<UInt8>) {
    precondition(source.count == count)
    var buffer = InlineArray<count, UInt8>(repeating: 0)
    for i in 0..<count {
      buffer[i] = source[i]
    }
    storage = buffer
  }

  /// A fresh copy of the stored bytes.
  var bytes: [UInt8] {
    copySpan(storage.span)
  }

  /// Borrows the stored bytes as a read-only `Span` without copying.
  func withSpan<R>(_ body: (Span<UInt8>) throws -> R) rethrows -> R {
    try body(storage.span)
  }

  deinit {
    var span = storage.mutableSpan
    zeroize(&span)
    _ = consume span
  }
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

  convenience init(_ source: [UInt8]) {
    self.init(source.span)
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
