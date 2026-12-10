/// An identity root encoded as 24 BIP 39 English recovery words.
///
/// The words encode 256 bits of entropy and a checksum, not a BIP 39 wallet seed.
/// Identity signing seeds use HKDF-SHA256 with an algorithm-qualified identity context.
public struct IdentitySeed: Sendable {
  /// CBOR field keys of the derivation context.
  public static let cborKeyTag: UInt64 = 0
  public static let cborKeyVersion: UInt64 = 1
  public static let cborKeyPurpose: UInt64 = 2
  public static let cborKeyAlgorithm: UInt64 = 3
  /// The number of words in a phrase.
  public static let wordCount = 24

  private let storage: SecureBytes

  /// The 32 bytes of entropy the words encode.
  public var entropy: [UInt8] { storage.bytes }

  /// The identity seed that encodes 32 bytes of `entropy`.
  public init(entropy: [UInt8]) throws(DiemError) {
    guard entropy.count == 32 else { throw .invalidKey }
    storage = SecureBytes(entropy)
  }

  /// A new identity seed from the backend's random bytes.
  public static func generate(using backend: some CryptoBackend) throws(DiemError) -> Self {
    var raw = backend.randomBytes(count: 32)
    defer { zeroize(&raw) }
    return try Self(entropy: raw)
  }

  /// Decodes a written phrase. Words are separated by whitespace and matched without regard
  /// to ASCII case. An unknown word, a wrong word count or a failed checksum throws
  /// ``DiemError/invalidEncoding``.
  public init(phrase: String) throws(DiemError) {
    let list = PaperWords.all()
    var bytes = [UInt8](repeating: 0, count: 33)
    defer { zeroize(&bytes) }
    var byteCount = 0
    var accumulator: UInt32 = 0
    var bits: UInt32 = 0
    var count = 0
    for word in Self.words(in: phrase) {
      guard count < Self.wordCount, let index = PaperWords.index(of: word, in: list) else {
        throw .invalidEncoding
      }
      count += 1
      accumulator = accumulator << 11 | UInt32(index)
      bits += 11
      while bits >= 8 {
        bits -= 8
        guard byteCount < 33 else { throw .invalidEncoding }
        bytes[byteCount] = UInt8(truncatingIfNeeded: accumulator >> bits)
        byteCount += 1
      }
      accumulator &= (1 << bits) - 1
    }
    guard count == Self.wordCount, byteCount == 33 else { throw .invalidEncoding }
    var candidate = [UInt8]()
    candidate.reserveCapacity(32)
    defer { zeroize(&candidate) }
    for i in 0..<32 { candidate.append(bytes[i]) }
    guard SHA2.sha256(candidate)[0] == bytes[32] else { throw .invalidEncoding }
    storage = SecureBytes(candidate)
  }

  /// The 24 lowercase words, in order.
  public var words: [String] {
    let list = PaperWords.all()
    var rawEntropy = storage.bytes
    defer { zeroize(&rawEntropy) }
    var input = rawEntropy
    defer { zeroize(&input) }
    input.append(SHA2.sha256(rawEntropy)[0])
    var words: [String] = []
    words.reserveCapacity(Self.wordCount)
    var accumulator: UInt32 = 0
    var bits: UInt32 = 0
    for byte in input {
      accumulator = accumulator << 8 | UInt32(byte)
      bits += 8
      if bits >= 11 {
        bits -= 11
        words.append(String(decoding: list[Int(accumulator >> bits)], as: UTF8.self))
        accumulator &= (1 << bits) - 1
      }
    }
    return words
  }

  /// The words separated by single spaces.
  public var phrase: String { words.joined(separator: " ") }

  /// The identity key seed for `algorithm`. Ed25519, ML-DSA-87 and ML-DSA-65 take the 32
  /// derived bytes (for ML-DSA, the FIPS 204 key-generation seed); P-256 and P-384 throw
  /// ``DiemError/unsupportedAlgorithm``.
  func seed(for algorithm: PublicKey.Algorithm) throws(DiemError) -> [UInt8] {
    switch algorithm {
    case .ed25519, .mlDSA65, .mlDSA87: break
    case .p256, .p384: throw .unsupportedAlgorithm
    }
    // HKDF-SHA256 (RFC 5869) with an empty salt, for one 32-byte block.
    var rawEntropy = storage.bytes
    defer { zeroize(&rawEntropy) }
    var pseudorandomKey = Self.hmac(key: [], rawEntropy)
    defer { zeroize(&pseudorandomKey) }
    return Self.hmac(key: pseudorandomKey, Self.derivationInfo(for: algorithm) + [1])
  }

  /// The canonical HKDF info that derives the identity key seed for `algorithm`.
  static func derivationInfo(for algorithm: PublicKey.Algorithm) -> [UInt8] {
    CBOR.record([
      Self.cborKeyTag: .text("Diem/identity-seed"), Self.cborKeyVersion: .unsigned(1),
      Self.cborKeyPurpose: .unsigned(PublicKey.Purpose.identity.rawValue),
      Self.cborKeyAlgorithm: .unsigned(algorithm.rawValue),
    ]).encoded
  }

  /// Derives the identity key for `algorithm`.
  public func identityKey(
    _ algorithm: PublicKey.Algorithm, using backend: some CryptoBackend
  ) async throws -> IdentityPrivateKey {
    var derived = try seed(for: algorithm)
    defer { zeroize(&derived) }
    return try IdentityPrivateKey(
      await backend.makePrivateKey(algorithm, for: .identity, restoring: derived))
  }

  /// Derives and checks the identity key against `identity`.
  public func identityKey(matching identity: IdentityPublicKey, using backend: some CryptoBackend)
    async throws -> IdentityPrivateKey
  {
    let key = try await identityKey(identity.key.algorithm, using: backend)
    guard key.publicKey == identity else { throw DiemError.identityMismatch }
    return key
  }

  /// The succession from `predecessor` to this seed's ML-DSA-87 identity, and that key.
  ///
  /// `predecessor` must be the seed's identity of its algorithm
  /// (``identityKey(matching:using:)``): another identity throws
  /// ``DiemError/identityMismatch``, as does the seed's own ML-DSA-87 identity, which cannot
  /// succeed itself.
  public func succession(of predecessor: IdentityPublicKey, using backend: some CryptoBackend)
    async throws -> (succession: IdentitySuccession, successor: IdentityPrivateKey)
  {
    let old = try await identityKey(matching: predecessor, using: backend)
    let new = try await identityKey(PublicKey.Purpose.identity.defaultAlgorithm, using: backend)
    return (try await IdentitySuccession(from: old, to: new), new)
  }

  /// Lowercase ASCII words of `phrase`, split at whitespace.
  private static func words(in phrase: String) -> [[UInt8]] {
    var words: [[UInt8]] = []
    var word: [UInt8] = []
    for byte in phrase.utf8 {
      if byte == 0x20 || (0x09...0x0d).contains(byte) {
        if !word.isEmpty { words.append(word) }
        word = []
      } else {
        word.append((0x41...0x5a).contains(byte) ? byte | 0x20 : byte)
      }
    }
    if !word.isEmpty { words.append(word) }
    return words
  }

  private static func hmac(key: [UInt8], _ message: [UInt8]) -> [UInt8] {
    var padded = key
    defer { zeroize(&padded) }
    padded.append(contentsOf: repeatElement(0, count: 64 - key.count))
    var innerInput: [UInt8] = []
    innerInput.reserveCapacity(64 + message.count)
    defer { zeroize(&innerInput) }
    var outerInput: [UInt8] = []
    outerInput.reserveCapacity(96)
    defer { zeroize(&outerInput) }
    for byte in padded { innerInput.append(byte ^ 0x36) }
    innerInput.append(contentsOf: message)
    var innerHash = SHA2.sha256(innerInput)
    defer { zeroize(&innerHash) }
    for byte in padded { outerInput.append(byte ^ 0x5c) }
    outerInput.append(contentsOf: innerHash)
    return SHA2.sha256(outerInput)
  }
}

extension PaperWords {
  /// Every word's ASCII bytes, in order.
  static func all() -> [ArraySlice<UInt8>] {
    Array(list.utf8).split(separator: 0x0a)
  }

  /// The position of `word` in the sorted `list`.
  static func index(of word: [UInt8], in list: [ArraySlice<UInt8>]) -> Int? {
    var low = 0
    var high = list.count
    while low < high {
      let middle = (low + high) / 2
      if list[middle].elementsEqual(word) { return middle }
      if list[middle].lexicographicallyPrecedes(word) { low = middle + 1 } else { high = middle }
    }
    return nil
  }
}
