/// Canonical low-S ECDSA P-256 signature normalization and validation.
///
/// A canonical raw P-256 signature is 64 bytes (`r ‖ s`, big-endian) with
/// `1 <= r < n` and `1 <= s <= floor(n / 2)`, preventing ECDSA `(r, s)` / `(r, n - s)`
/// signature malleability. Diem signs only canonical signatures; which forms a verifier
/// accepts depends on the record's ``SignaturePolicy``.
public enum P256Signature {
  /// NIST P-256 curve order `n` in big-endian 64-bit limbs.
  private static let order: InlineArray<4, UInt64> = [
    0xFFFF_FFFF_0000_0000,
    0xFFFF_FFFF_FFFF_FFFF,
    0xBCE6_FAAD_A717_9E84,
    0xF3B9_CAC2_FC63_2551,
  ]

  /// `floor(n / 2)` in big-endian 64-bit limbs.
  private static let halfOrder: InlineArray<4, UInt64> = [
    0x7FFF_FFFF_8000_0000,
    0x7FFF_FFFF_FFFF_FFFF,
    0xDE73_7D56_D38B_CF42,
    0x79DC_E561_7E31_92A8,
  ]

  /// Whether `signature` is a 64-byte canonical low-S P-256 signature (`1 <= r < n` and
  /// `1 <= s <= floor(n / 2)`).
  public static func isCanonical(_ signature: Span<UInt8>) -> Bool {
    guard signature.count == 64 else { return false }
    let r = loadScalar(signature, offset: 0)
    let s = loadScalar(signature, offset: 32)
    return !isZero(r) && isLessThan(r, order) && !isZero(s) && !isGreaterThan(s, halfOrder)
  }

  /// Whether `signature` is a 64-byte canonical low-S P-256 signature.
  public static func isCanonical(_ signature: [UInt8]) -> Bool {
    isCanonical(signature.span)
  }

  /// Normalizes a 64-byte raw P-256 signature to canonical low-S form in place.
  ///
  /// Throws ``DiemError/invalidSignature`` unless the signature is 64 bytes with
  /// `1 <= r < n` and `1 <= s < n`.
  public static func normalize(_ signature: inout MutableSpan<UInt8>) throws(DiemError) {
    guard signature.count == 64 else { throw .invalidSignature }
    let r = loadScalar(signature.span, offset: 0)
    var s = loadScalar(signature.span, offset: 32)
    guard !isZero(r), isLessThan(r, order), !isZero(s), isLessThan(s, order) else {
      throw .invalidSignature
    }
    if isGreaterThan(s, halfOrder) {
      s = subtract(order, s)
      storeScalar(s, into: &signature, offset: 32)
    }
  }

  /// Returns the canonical low-S form of a 64-byte raw P-256 signature.
  ///
  /// Throws ``DiemError/invalidSignature`` unless the signature is 64 bytes with
  /// `1 <= r < n` and `1 <= s < n`.
  public static func normalize(_ signature: [UInt8]) throws(DiemError) -> [UInt8] {
    var copy = signature
    var span = copy.mutableSpan
    try normalize(&span)
    _ = consume span
    return copy
  }

  /// Negates the `s` component (`s -> n - s`) of a valid 64-byte signature, for testing
  /// rejection of high-S malleable signatures.
  static func negateS(_ signature: [UInt8]) throws(DiemError) -> [UInt8] {
    guard signature.count == 64 else { throw .invalidSignature }
    var copy = signature
    var span = copy.mutableSpan
    let r = loadScalar(span.span, offset: 0)
    let s = loadScalar(span.span, offset: 32)
    guard !isZero(r), isLessThan(r, order), !isZero(s), isLessThan(s, order) else {
      throw .invalidSignature
    }
    storeScalar(subtract(order, s), into: &span, offset: 32)
    _ = consume span
    return copy
  }

  private static func loadScalar(_ span: Span<UInt8>, offset: Int) -> InlineArray<4, UInt64> {
    var limbs = InlineArray<4, UInt64>(repeating: 0)
    for limb in 0..<4 {
      let base = offset + limb * 8
      var value: UInt64 = 0
      for i in 0..<8 {
        value = (value << 8) | UInt64(span[base + i])
      }
      limbs[limb] = value
    }
    return limbs
  }

  private static func storeScalar(
    _ value: InlineArray<4, UInt64>, into span: inout MutableSpan<UInt8>, offset: Int
  ) {
    for limb in 0..<4 {
      let word = value[limb]
      let base = offset + limb * 8
      for i in 0..<8 {
        span[base + i] = UInt8(truncatingIfNeeded: word >> ((7 - i) * 8))
      }
    }
  }

  private static func isZero(_ a: InlineArray<4, UInt64>) -> Bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
  }

  private static func isLessThan(_ a: InlineArray<4, UInt64>, _ b: InlineArray<4, UInt64>) -> Bool {
    for i in 0..<4 {
      if a[i] != b[i] { return a[i] < b[i] }
    }
    return false
  }

  private static func isGreaterThan(_ a: InlineArray<4, UInt64>, _ b: InlineArray<4, UInt64>) -> Bool {
    isLessThan(b, a)
  }

  private static func subtract(
    _ a: InlineArray<4, UInt64>, _ b: InlineArray<4, UInt64>
  ) -> InlineArray<4, UInt64> {
    var result = InlineArray<4, UInt64>(repeating: 0)
    var borrow: UInt64 = 0
    for i in (0..<4).reversed() {
      let (diff1, overflow1) = a[i].subtractingReportingOverflow(b[i])
      let (diff2, overflow2) = diff1.subtractingReportingOverflow(borrow)
      result[i] = diff2
      borrow = (overflow1 || overflow2) ? 1 : 0
    }
    return result
  }
}
