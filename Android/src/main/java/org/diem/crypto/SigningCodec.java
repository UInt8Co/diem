package org.diem.crypto;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECParameterSpec;
import java.util.Arrays;

/** Encodings for Diem signing keys that need no Android classes: ML-DSA-65 raw public keys
 * from SubjectPublicKeyInfo, SEC1 EC points and canonical low-S IEEE P1363 signatures. */
final class SigningCodec {
  private SigningCodec() {}

  /** Diem signing algorithm codes. */
  static final int P256 = 2, ML_DSA_65 = 5, P384 = 7;
  static final int ML_DSA_65_PUBLIC_KEY_BYTES = 1952, ML_DSA_65_SIGNATURE_BYTES = 3309;

  static final BigInteger P256_N = new BigInteger(
      "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
  static final BigInteger P384_N = new BigInteger(
      "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
      + "581a0db248b0a77aecec196accc52973", 16);

  /** AlgorithmIdentifier contents for id-ml-dsa-65 (2.16.840.1.101.3.4.3.18), parameters absent. */
  private static final byte[] ML_DSA_65_ALGORITHM =
      {0x06, 0x09, 0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12};

  static BigInteger order(int algorithm) throws GeneralSecurityException {
    if (algorithm == P256) return P256_N;
    if (algorithm == P384) return P384_N;
    throw new GeneralSecurityException("Not an ECDSA algorithm");
  }

  static int coordinateBytes(int algorithm) throws GeneralSecurityException {
    return order(algorithm).bitLength() == 256 ? 32 : 48;
  }

  /** Raw 1,952-byte ML-DSA-65 key from a DER SubjectPublicKeyInfo; rejects any other shape. */
  static byte[] mlDsa65PublicKey(byte[] spki) throws GeneralSecurityException {
    int[] outer = tlv(spki, 0, spki.length, 0x30);
    if (outer[1] + outer[2] != spki.length) throw new GeneralSecurityException("Trailing SPKI bytes");
    int[] algorithm = tlv(spki, outer[1], spki.length, 0x30);
    if (!Arrays.equals(Arrays.copyOfRange(spki, algorithm[1], algorithm[1] + algorithm[2]),
        ML_DSA_65_ALGORITHM)) {
      throw new GeneralSecurityException("Not an ML-DSA-65 key");
    }
    int[] bits = tlv(spki, algorithm[1] + algorithm[2], spki.length, 0x03);
    if (bits[1] + bits[2] != spki.length || bits[2] != ML_DSA_65_PUBLIC_KEY_BYTES + 1
        || spki[bits[1]] != 0) {
      throw new GeneralSecurityException("ML-DSA-65 public key length");
    }
    return Arrays.copyOfRange(spki, bits[1] + 1, bits[1] + bits[2]);
  }

  /** Reads one DER element at {@code offset}: returns {tag, contentOffset, contentLength}. */
  private static int[] tlv(byte[] der, int offset, int end, int tag) throws GeneralSecurityException {
    if (offset + 2 > end || (der[offset] & 255) != tag) throw new GeneralSecurityException("DER tag");
    int length = der[offset + 1] & 255, p = offset + 2;
    if (length >= 128) {
      int count = length & 127;
      if (count == 0 || count > 2 || p + count > end) throw new GeneralSecurityException("DER length");
      length = 0;
      for (int i = 0; i < count; i++) length = (length << 8) | (der[p++] & 255);
      if (length < 128 || (count == 2 && length < 256)) throw new GeneralSecurityException("DER length form");
    }
    if (length > end - p) throw new GeneralSecurityException("DER truncated");
    return new int[] {tag, p, length};
  }

  /** SEC1 uncompressed point ({@code 0x04 || X || Y}) of a P-256 or P-384 public key. */
  static byte[] ecPublicKey(ECPublicKey key, int algorithm) throws GeneralSecurityException {
    int size = coordinateBytes(algorithm);
    ECParameterSpec params = key.getParams();
    if (params == null || !order(algorithm).equals(params.getOrder())) {
      throw new GeneralSecurityException("Wrong curve");
    }
    BigInteger x = key.getW().getAffineX(), y = key.getW().getAffineY();
    byte[] encoded = new byte[1 + 2 * size];
    encoded[0] = 4;
    coordinate(x, encoded, 1, size);
    coordinate(y, encoded, 1 + size, size);
    return encoded;
  }

  /** Diem algorithm code (2 or 7) of an EC public key, by group order. */
  static int ecAlgorithm(ECPublicKey key) throws GeneralSecurityException {
    ECParameterSpec params = key.getParams();
    if (params != null) {
      if (P256_N.equals(params.getOrder())) return P256;
      if (P384_N.equals(params.getOrder())) return P384;
    }
    throw new GeneralSecurityException("Unsupported curve");
  }

  private static void coordinate(BigInteger value, byte[] out, int offset, int size)
      throws GeneralSecurityException {
    if (value.signum() < 0 || value.bitLength() > size * 8) throw new GeneralSecurityException("Coordinate");
    byte[] bytes = value.toByteArray();
    int start = bytes.length > size ? bytes.length - size : 0;
    System.arraycopy(bytes, start, out, offset + size - (bytes.length - start), bytes.length - start);
  }

  /** Converts a DER ECDSA signature to canonical low-S {@code r || s} for P-256 or P-384. */
  static byte[] p1363(byte[] der, int algorithm) throws GeneralSecurityException {
    int size = coordinateBytes(algorithm);
    BigInteger n = order(algorithm);
    if (der.length < 8 || der.length > 2 * (size + 3) + 2 || der[0] != 0x30 || (der[1] & 255) != der.length - 2) {
      throw new GeneralSecurityException("ECDSA signature encoding");
    }
    byte[] raw = new byte[2 * size]; int p = 2;
    for (int offset = 0; offset < 2 * size; offset += size) {
      if (p + 2 > der.length || der[p++] != 2) throw new GeneralSecurityException("ECDSA integer");
      int count = der[p++] & 255;
      if (count == 0 || count > size + 1 || p + count > der.length || (der[p] & 128) != 0) {
        throw new GeneralSecurityException("ECDSA integer length");
      }
      if (count > 1 && der[p] == 0) {
        if ((der[p + 1] & 128) == 0) throw new GeneralSecurityException("Nonminimal ECDSA integer");
        p++; count--;
      }
      if (count > size) throw new GeneralSecurityException("ECDSA overflow");
      System.arraycopy(der, p, raw, offset + size - count, count); p += count;
    }
    if (p != der.length) throw new GeneralSecurityException("Trailing ECDSA bytes");
    // Canonical low-S (1 <= r < n, 1 <= s <= n/2) prevents signature malleability.
    BigInteger r = new BigInteger(1, Arrays.copyOfRange(raw, 0, size));
    BigInteger s = new BigInteger(1, Arrays.copyOfRange(raw, size, 2 * size));
    if (r.signum() <= 0 || r.compareTo(n) >= 0 || s.signum() <= 0 || s.compareTo(n) >= 0) {
      throw new GeneralSecurityException("ECDSA scalar out of range");
    }
    if (s.compareTo(n.shiftRight(1)) > 0) {
      Arrays.fill(raw, size, 2 * size, (byte) 0);
      coordinate(n.subtract(s), raw, size, size);
    }
    return raw;
  }
}
