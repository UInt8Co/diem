/// Canonical low-S ECDSA P-256 signature normalization and validation.
///
/// A canonical raw P-256 signature is 64 bytes (`r ‖ s`, big-endian) with
/// `1 <= r < n` and `1 <= s <= floor(n / 2)`, preventing ECDSA `(r, s)` / `(r, n - s)`
/// signature malleability. Diem signs only canonical signatures; which forms a verifier
/// accepts depends on the record's ``SignaturePolicy``.
public enum P256Signature {
  static let curve = ECDSALowS(
    order: [
      0xFFFF_FFFF_0000_0000,
      0xFFFF_FFFF_FFFF_FFFF,
      0xBCE6_FAAD_A717_9E84,
      0xF3B9_CAC2_FC63_2551,
    ],
    halfOrder: [
      0x7FFF_FFFF_8000_0000,
      0x7FFF_FFFF_FFFF_FFFF,
      0xDE73_7D56_D38B_CF42,
      0x79DC_E561_7E31_92A8,
    ])

  /// Whether `signature` is a 64-byte canonical low-S P-256 signature (`1 <= r < n` and
  /// `1 <= s <= floor(n / 2)`).
  public static func isCanonical(_ signature: Span<UInt8>) -> Bool {
    curve.isCanonical(signature)
  }

  /// Whether `signature` is a 64-byte canonical low-S P-256 signature.
  public static func isCanonical(_ signature: [UInt8]) -> Bool {
    signature.withSpan { isCanonical($0) }
  }

  /// Normalizes a 64-byte raw P-256 signature to canonical low-S form in place.
  ///
  /// Throws ``DiemError/invalidSignature`` unless the signature is 64 bytes with
  /// `1 <= r < n` and `1 <= s < n`.
  public static func normalize(_ signature: inout MutableSpan<UInt8>) throws(DiemError) {
    try curve.normalize(&signature)
  }

  /// Returns the canonical low-S form of a 64-byte raw P-256 signature.
  ///
  /// Throws ``DiemError/invalidSignature`` unless the signature is 64 bytes with
  /// `1 <= r < n` and `1 <= s < n`.
  public static func normalize(_ signature: [UInt8]) throws(DiemError) -> [UInt8] {
    try curve.normalize(signature)
  }

  /// Negates the `s` component (`s -> n - s`) of a valid 64-byte signature, for testing
  /// rejection of high-S malleable signatures.
  static func negateS(_ signature: [UInt8]) throws(DiemError) -> [UInt8] {
    try curve.negateS(signature)
  }
}

/// Canonical low-S ECDSA P-384 signature normalization and validation.
///
/// A canonical raw P-384 signature is 96 bytes (`r ‖ s`, big-endian) with
/// `1 <= r < n` and `1 <= s <= floor(n / 2)`. Diem signs only canonical signatures and, as
/// no P-384 record predates that rule, verifies only canonical ones under every
/// ``SignaturePolicy``.
public enum P384Signature {
  static let curve = ECDSALowS(
    order: [
      0xFFFF_FFFF_FFFF_FFFF,
      0xFFFF_FFFF_FFFF_FFFF,
      0xFFFF_FFFF_FFFF_FFFF,
      0xC763_4D81_F437_2DDF,
      0x581A_0DB2_48B0_A77A,
      0xECEC_196A_CCC5_2973,
    ],
    halfOrder: [
      0x7FFF_FFFF_FFFF_FFFF,
      0xFFFF_FFFF_FFFF_FFFF,
      0xFFFF_FFFF_FFFF_FFFF,
      0xE3B1_A6C0_FA1B_96EF,
      0xAC0D_06D9_2458_53BD,
      0x7676_0CB5_6662_94B9,
    ])

  /// Whether `signature` is a 96-byte canonical low-S P-384 signature (`1 <= r < n` and
  /// `1 <= s <= floor(n / 2)`).
  public static func isCanonical(_ signature: Span<UInt8>) -> Bool {
    curve.isCanonical(signature)
  }

  /// Whether `signature` is a 96-byte canonical low-S P-384 signature.
  public static func isCanonical(_ signature: [UInt8]) -> Bool {
    signature.withSpan { isCanonical($0) }
  }

  /// Normalizes a 96-byte raw P-384 signature to canonical low-S form in place.
  ///
  /// Throws ``DiemError/invalidSignature`` unless the signature is 96 bytes with
  /// `1 <= r < n` and `1 <= s < n`.
  public static func normalize(_ signature: inout MutableSpan<UInt8>) throws(DiemError) {
    try curve.normalize(&signature)
  }

  /// Returns the canonical low-S form of a 96-byte raw P-384 signature.
  ///
  /// Throws ``DiemError/invalidSignature`` unless the signature is 96 bytes with
  /// `1 <= r < n` and `1 <= s < n`.
  public static func normalize(_ signature: [UInt8]) throws(DiemError) -> [UInt8] {
    try curve.normalize(signature)
  }

  /// Negates the `s` component (`s -> n - s`) of a valid 96-byte signature, for testing
  /// rejection of high-S malleable signatures.
  static func negateS(_ signature: [UInt8]) throws(DiemError) -> [UInt8] {
    try curve.negateS(signature)
  }
}

/// Low-S arithmetic on raw `r ‖ s` ECDSA signatures for one curve order, as big-endian
/// 64-bit limbs.
struct ECDSALowS: Sendable {
  let order: [UInt64]
  let halfOrder: [UInt64]

  private var limbs: Int { order.count }
  private var scalarBytes: Int { limbs * 8 }
  var signatureBytes: Int { scalarBytes * 2 }

  func isCanonical(_ signature: Span<UInt8>) -> Bool {
    guard signature.count == signatureBytes else { return false }
    let r = loadScalar(signature, offset: 0)
    let s = loadScalar(signature, offset: scalarBytes)
    return !isZero(r) && isLessThan(r, order) && !isZero(s) && !isLessThan(halfOrder, s)
  }

  func normalize(_ signature: inout MutableSpan<UInt8>) throws(DiemError) {
    guard signature.count == signatureBytes else { throw .invalidSignature }
    let r = loadScalar(signature.span, offset: 0)
    let s = loadScalar(signature.span, offset: scalarBytes)
    guard !isZero(r), isLessThan(r, order), !isZero(s), isLessThan(s, order) else {
      throw .invalidSignature
    }
    if isLessThan(halfOrder, s) {
      storeScalar(subtract(order, s), into: &signature, offset: scalarBytes)
    }
  }

  func normalize(_ signature: [UInt8]) throws(DiemError) -> [UInt8] {
    var copy = signature
    try copy.withMutableSpan { span throws(DiemError) in try normalize(&span) }
    return copy
  }

  func negateS(_ signature: [UInt8]) throws(DiemError) -> [UInt8] {
    guard signature.count == signatureBytes else { throw .invalidSignature }
    var copy = signature
    try copy.withMutableSpan { span throws(DiemError) in
      let r = loadScalar(span.span, offset: 0)
      let s = loadScalar(span.span, offset: scalarBytes)
      guard !isZero(r), isLessThan(r, order), !isZero(s), isLessThan(s, order) else {
        throw .invalidSignature
      }
      storeScalar(subtract(order, s), into: &span, offset: scalarBytes)
    }
    return copy
  }

  private func loadScalar(_ span: Span<UInt8>, offset: Int) -> [UInt64] {
    var result = [UInt64](repeating: 0, count: limbs)
    for limb in 0..<limbs {
      let base = offset + limb * 8
      var value: UInt64 = 0
      for i in 0..<8 {
        value = (value << 8) | UInt64(span[base + i])
      }
      result[limb] = value
    }
    return result
  }

  private func storeScalar(_ value: [UInt64], into span: inout MutableSpan<UInt8>, offset: Int) {
    for limb in 0..<limbs {
      let word = value[limb]
      let base = offset + limb * 8
      for i in 0..<8 {
        span[base + i] = UInt8(truncatingIfNeeded: word >> ((7 - i) * 8))
      }
    }
  }

  private func isZero(_ a: [UInt64]) -> Bool {
    a.allSatisfy { $0 == 0 }
  }

  private func isLessThan(_ a: [UInt64], _ b: [UInt64]) -> Bool {
    for i in 0..<limbs where a[i] != b[i] {
      return a[i] < b[i]
    }
    return false
  }

  private func subtract(_ a: [UInt64], _ b: [UInt64]) -> [UInt64] {
    var result = [UInt64](repeating: 0, count: limbs)
    var borrow: UInt64 = 0
    for i in (0..<limbs).reversed() {
      let (diff1, overflow1) = a[i].subtractingReportingOverflow(b[i])
      let (diff2, overflow2) = diff1.subtractingReportingOverflow(borrow)
      result[i] = diff2
      borrow = (overflow1 || overflow2) ? 1 : 0
    }
    return result
  }
}
