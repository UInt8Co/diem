import Testing
@testable import Diem

@Suite struct SecureBytesTests {
  @Test func zeroizeOverwritesArrayBufferInPlace() {
    var secret: [UInt8] = Array(1...64)
    let rawAddress = secret.withUnsafeBytes { $0.baseAddress! }
    var span = secret.mutableSpan
    var sameBuffer = false
    span.withUnsafeMutableBytes { buf in
      sameBuffer = (UnsafeRawPointer(buf.baseAddress!) == rawAddress)
    }
    zeroize(&span)
    _ = consume span
    #expect(sameBuffer)
    #expect(secret.allSatisfy { $0 == 0 })

    zeroize(&secret)
    #expect(secret.isEmpty)
  }

  @Test func secureFixedBytesCopiesAndScrubsOnDeinit() {
    let source: [UInt8] = Array(0..<32)
    let fixed = SecureFixedBytes<32>(source.span)
    #expect(fixed.bytes == source)
    fixed.withSpan { span in
      #expect(span.count == 32)
      #expect(span[0] == 0 && span[31] == 31)
    }
  }

  @Test func secureBytesDoesNotAliasCallerBuffer() {
    var source: [UInt8] = [10, 20, 30, 40]
    let secure = SecureBytes(source)
    source[0] = 99
    #expect(secure.bytes == [10, 20, 30, 40])
    var exported = secure.bytes
    exported[1] = 88
    #expect(secure.bytes == [10, 20, 30, 40])
  }

  @Test func encryptionPrivateKeyGatesSoftwareRawRepresentation() throws {
    let pub = try EncryptionPublicKey(algorithm: .x25519, rawRepresentation: [UInt8](repeating: 7, count: 32))
    let sw = EncryptionPrivateKey(publicKey: pub, protection: .software, rawRepresentation: [1, 2, 3]) { _, _ in [] }
    #expect(sw.rawRepresentation == [1, 2, 3])
    let hw = EncryptionPrivateKey(publicKey: pub, protection: .hardware, rawRepresentation: [1, 2, 3]) { _, _ in [] }
    #expect(hw.rawRepresentation == nil)
    let nonExp = EncryptionPrivateKey(publicKey: pub, protection: .nonExportable, rawRepresentation: [1, 2, 3]) { _, _ in [] }
    #expect(nonExp.rawRepresentation == nil)
  }
}
