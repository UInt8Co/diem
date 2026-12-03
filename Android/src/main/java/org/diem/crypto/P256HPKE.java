package org.diem.crypto;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** RFC 9180 base-mode receiver, suite (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256,
 * AES-256-GCM), sequence zero. ECDH accepts an opaque Android Keystore key.
 * This is a one-message envelope, never a reusable HPKE stream context. */
public final class P256HPKE {
  private P256HPKE() {}
  private static final byte[] KEM = {75, 69, 77, 0, 16};
  private static final byte[] SUITE = {72, 80, 75, 69, 0, 16, 0, 1, 0, 2};
  private static final byte[] VERSION = "HPKE-v1".getBytes(StandardCharsets.US_ASCII);
  // NIST P-256 (secp256r1) domain parameters: y^2 = x^3 + ax + b (mod p), cofactor 1, prime order n.
  static final BigInteger P256_P = new BigInteger(
      "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
  static final BigInteger P256_A = new BigInteger(
      "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16);
  static final BigInteger P256_B = new BigInteger(
      "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
  static final BigInteger P256_N = new BigInteger(
      "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
  static final BigInteger P256_HALF_N = P256_N.shiftRight(1);

  public static byte[] open(PrivateKey recipient, PublicKey publicKey, byte[] enc,
      byte[] ciphertext, byte[] context) throws GeneralSecurityException {
    if (recipient == null || publicKey == null || enc == null || ciphertext == null || context == null) {
      throw new GeneralSecurityException("Missing HPKE parameter");
    }
    if (ciphertext.length < 16 || ciphertext.length > 262144 || context.length > 262144) {
      throw new GeneralSecurityException("Envelope limit");
    }
    byte[] dh = null, eae = null, shared = null, schedule = null, secret = null, key = null, nonce = null;
    try {
      KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
      agreement.init(recipient);
      agreement.doPhase(decodePublicKey(enc), true);
      dh = agreement.generateSecret();
      if (dh == null || dh.length != 32 || isAllZero(dh)) {
        throw new GeneralSecurityException("Invalid ECDH shared secret");
      }
      eae = extract(new byte[0], KEM, "eae_prk", dh);
      shared = expand(eae, KEM, "shared_secret", concat(enc, encodePublicKey(publicKey)), 32);
      schedule = concat(new byte[] {0},
          extract(new byte[0], SUITE, "psk_id_hash", new byte[0]),
          extract(new byte[0], SUITE, "info_hash", context));
      secret = extract(shared, SUITE, "secret", new byte[0]);
      key = expand(secret, SUITE, "key", schedule, 32);
      nonce = expand(secret, SUITE, "base_nonce", schedule, 12);
      Cipher aead = Cipher.getInstance("AES/GCM/NoPadding");
      aead.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
      aead.updateAAD(context);
      return aead.doFinal(ciphertext);
    } finally {
      clear(dh); clear(eae); clear(shared); clear(schedule); clear(secret); clear(key); clear(nonce);
    }
  }

  public static PublicKey decodePublicKey(byte[] encoded) throws GeneralSecurityException {
    if (encoded == null || encoded.length != 65 || encoded[0] != 4) {
      throw new GeneralSecurityException("SEC1 key");
    }
    BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 33));
    BigInteger y = new BigInteger(1, Arrays.copyOfRange(encoded, 33, 65));
    validatePoint(x, y);
    AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
    parameters.init(new ECGenParameterSpec("secp256r1"));
    ECParameterSpec curve = parameters.getParameterSpec(ECParameterSpec.class);
    ECPoint point = new ECPoint(x, y);
    return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, curve));
  }

  public static byte[] encodePublicKey(PublicKey key) throws GeneralSecurityException {
    if (!(key instanceof ECPublicKey)) throw new GeneralSecurityException("P-256 key required");
    ECPublicKey ec = (ECPublicKey) key;
    AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
    parameters.init(new ECGenParameterSpec("secp256r1"));
    ECParameterSpec expected = parameters.getParameterSpec(ECParameterSpec.class);
    if (!ec.getParams().getCurve().equals(expected.getCurve())
        || !ec.getParams().getGenerator().equals(expected.getGenerator())
        || !ec.getParams().getOrder().equals(expected.getOrder())) {
      throw new GeneralSecurityException("Wrong curve");
    }
    ECPoint w = ec.getW();
    if (w == null || ECPoint.POINT_INFINITY.equals(w)) {
      throw new GeneralSecurityException("Point at infinity");
    }
    validatePoint(w.getAffineX(), w.getAffineY());
    byte[] encoded = new byte[65]; encoded[0] = 4;
    coordinate(w.getAffineX(), encoded, 1);
    coordinate(w.getAffineY(), encoded, 33);
    return encoded;
  }

  private static void validatePoint(BigInteger x, BigInteger y) throws GeneralSecurityException {
    if (x == null || y == null
        || x.signum() < 0 || x.compareTo(P256_P) >= 0
        || y.signum() < 0 || y.compareTo(P256_P) >= 0) {
      throw new GeneralSecurityException("Point out of range");
    }
    // P-256 has cofactor 1 and prime order n, so every affine curve point has order n.
    BigInteger lhs = y.multiply(y).mod(P256_P);
    BigInteger rhs = x.multiply(x).mod(P256_P).add(P256_A).multiply(x).add(P256_B).mod(P256_P);
    if (!lhs.equals(rhs)) {
      throw new GeneralSecurityException("Point not on secp256r1");
    }
  }

  private static boolean isAllZero(byte[] bytes) {
    int acc = 0;
    for (byte b : bytes) acc |= (b & 0xff);
    return acc == 0;
  }
  private static void coordinate(BigInteger value, byte[] output, int offset)
      throws GeneralSecurityException {
    byte[] bytes = value.toByteArray();
    int start = bytes.length == 33 && bytes[0] == 0 ? 1 : 0;
    int length = bytes.length - start;
    if (value.signum() < 0 || length > 32) throw new GeneralSecurityException("Coordinate");
    System.arraycopy(bytes, start, output, offset + 32 - length, length);
  }
  private static byte[] extract(byte[] salt, byte[] suite, String label, byte[] ikm)
      throws GeneralSecurityException {
    byte[] labeled = concat(VERSION, suite, label.getBytes(StandardCharsets.US_ASCII), ikm);
    try {
      return hmac(salt.length == 0 ? new byte[32] : salt, labeled);
    } finally {
      clear(labeled);
    }
  }
  private static byte[] expand(byte[] prk, byte[] suite, String label, byte[] info, int length)
      throws GeneralSecurityException {
    // Every length needed by this suite fits one SHA-256 HKDF block.
    if (length < 1 || length > 32) throw new GeneralSecurityException("HKDF length");
    byte[] labeled = concat(new byte[] {(byte) (length >> 8), (byte) length}, VERSION,
        suite, label.getBytes(StandardCharsets.US_ASCII), info, new byte[] {1});
    byte[] mac = null;
    try {
      mac = hmac(prk, labeled);
      return Arrays.copyOf(mac, length);
    } finally {
      clear(labeled);
      clear(mac);
    }
  }
  private static byte[] hmac(byte[] key, byte[] input) throws GeneralSecurityException {
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(key, "HmacSHA256"));
    return mac.doFinal(input);
  }
  private static byte[] concat(byte[]... inputs) {
    int count = 0;
    for (byte[] input : inputs) count = Math.addExact(count, input.length);
    byte[] result = new byte[count]; int offset = 0;
    for (byte[] input : inputs) { System.arraycopy(input, 0, result, offset, input.length); offset += input.length; }
    return result;
  }
  private static void clear(byte[] bytes) { if (bytes != null) Arrays.fill(bytes, (byte) 0); }
}
