package org.diem.crypto;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.util.Arrays;

/** JVM checks for the Android signing encodings: P-384 and P-256 DER-to-P1363 with canonical
 * low-S, and ML-DSA-65 SubjectPublicKeyInfo stripping. ML-DSA uses BouncyCastle as a stand-in
 * for the Keystore. Run with bcprov on the class path; exits non-zero on failure. */
public final class SigningCodecVectors {
  public static void main(String[] args) throws Exception {
    java.security.Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
    for (String[] curve : new String[][] {{"secp384r1", "7", "SHA384withECDSA"}, {"secp256r1", "2", "SHA256withECDSA"}}) {
      int algorithm = Integer.parseInt(curve[1]);
      AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
      parameters.init(new ECGenParameterSpec(curve[0]));
      ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
      check(spec.getOrder().equals(SigningCodec.order(algorithm)), curve[0] + " group order constant");
      int size = SigningCodec.coordinateBytes(algorithm);
      BigInteger half = spec.getOrder().shiftRight(1);
      KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec(curve[0]));
      boolean sawHigh = false;
      for (int i = 0; i < 64; i++) {
        KeyPair pair = generator.generateKeyPair();
        byte[] message = new byte[] {(byte) i, 2, 3};
        Signature signer = Signature.getInstance(curve[2]);
        signer.initSign(pair.getPrivate()); signer.update(message);
        byte[] der = signer.sign();
        byte[] raw = SigningCodec.p1363(der, algorithm);
        check(raw.length == 2 * size, curve[0] + " signature length");
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(raw, size, 2 * size));
        check(s.signum() > 0 && s.compareTo(half) <= 0, curve[0] + " low-S");
        // The converted signature must still verify (s and n-s are both valid ECDSA).
        Signature verifier = Signature.getInstance(curve[2]);
        verifier.initVerify(pair.getPublic()); verifier.update(message);
        check(verifier.verify(toDer(raw, size)), curve[0] + " converted signature verifies");
        // Force a high-S encoding and require it to be normalised.
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(raw, 0, size));
        byte[] high = toDer(r, spec.getOrder().subtract(s));
        byte[] normalised = SigningCodec.p1363(high, algorithm);
        check(Arrays.equals(raw, normalised), curve[0] + " high-S normalised");
        sawHigh |= new BigInteger(1, Arrays.copyOfRange(SigningCodec.p1363(der, algorithm), size, 2 * size)).compareTo(half) <= 0;
        byte[] point = SigningCodec.ecPublicKey((ECPublicKey) pair.getPublic(), algorithm);
        ECPublicKey ec = (ECPublicKey) pair.getPublic();
        check(point.length == 1 + 2 * size && point[0] == 4, curve[0] + " SEC1 length");
        check(new BigInteger(1, Arrays.copyOfRange(point, 1, 1 + size)).equals(ec.getW().getAffineX())
            && new BigInteger(1, Arrays.copyOfRange(point, 1 + size, point.length)).equals(ec.getW().getAffineY()),
            curve[0] + " SEC1 coordinates");
        check(SigningCodec.ecAlgorithm(ec) == algorithm, curve[0] + " algorithm detection");
        // Malformed encodings.
        reject(() -> SigningCodec.p1363(Arrays.copyOf(der, der.length - 1), algorithm), "truncated DER");
        reject(() -> SigningCodec.p1363(concat(der, new byte[] {0}), algorithm), "trailing DER");
      }
      BigInteger n = spec.getOrder();
      reject(() -> SigningCodec.p1363(toDer(BigInteger.ZERO, BigInteger.ONE), algorithm), "r = 0");
      reject(() -> SigningCodec.p1363(toDer(BigInteger.ONE, n), algorithm), "s = n");
      check(sawHigh, "ran");
    }
    reject(() -> SigningCodec.order(5), "no order for ML-DSA");

    KeyPairGenerator mldsa = KeyPairGenerator.getInstance("ML-DSA-65", "BC");
    KeyPair pair = mldsa.generateKeyPair();
    byte[] spki = pair.getPublic().getEncoded();
    check(spki.length == 1974, "ML-DSA-65 SPKI length " + spki.length);
    byte[] raw = SigningCodec.mlDsa65PublicKey(spki);
    check(raw.length == 1952 && Arrays.equals(raw, Arrays.copyOfRange(spki, 22, spki.length)), "ML-DSA-65 raw key");
    Signature signer = Signature.getInstance("ML-DSA-65", "BC");
    signer.initSign(pair.getPrivate()); signer.update(new byte[] {1, 2, 3});
    check(signer.sign().length == SigningCodec.ML_DSA_65_SIGNATURE_BYTES, "ML-DSA-65 signature length");
    reject(() -> SigningCodec.mlDsa65PublicKey(Arrays.copyOf(spki, spki.length - 1)), "truncated SPKI");
    reject(() -> SigningCodec.mlDsa65PublicKey(concat(spki, new byte[] {0})), "trailing SPKI");
    byte[] wrongOid = spki.clone(); wrongOid[16] ^= 1;
    reject(() -> SigningCodec.mlDsa65PublicKey(wrongOid), "wrong OID");
    byte[] ml87 = KeyPairGenerator.getInstance("ML-DSA-87", "BC").generateKeyPair().getPublic().getEncoded();
    reject(() -> SigningCodec.mlDsa65PublicKey(ml87), "ML-DSA-87 key");
    reject(() -> SigningCodec.mlDsa65PublicKey(KeyPairGenerator.getInstance("EC").generateKeyPair().getPublic().getEncoded()), "EC SPKI");
    System.out.println("SigningCodec checks passed.");
  }

  private interface Action { void run() throws Exception; }
  private static void reject(Action action, String what) throws Exception {
    try { action.run(); } catch (GeneralSecurityException expected) { return; }
    throw new AssertionError("Accepted " + what);
  }
  private static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); }
  private static byte[] concat(byte[] a, byte[] b) {
    byte[] out = Arrays.copyOf(a, a.length + b.length); System.arraycopy(b, 0, out, a.length, b.length); return out;
  }
  private static byte[] toDer(byte[] raw, int size) {
    return toDer(new BigInteger(1, Arrays.copyOfRange(raw, 0, size)), new BigInteger(1, Arrays.copyOfRange(raw, size, 2 * size)));
  }
  private static byte[] toDer(BigInteger r, BigInteger s) {
    byte[] rb = r.toByteArray(), sb = s.toByteArray();
    byte[] out = new byte[6 + rb.length + sb.length];
    out[0] = 0x30; out[1] = (byte) (out.length - 2); out[2] = 2; out[3] = (byte) rb.length;
    System.arraycopy(rb, 0, out, 4, rb.length);
    out[4 + rb.length] = 2; out[5 + rb.length] = (byte) sb.length;
    System.arraycopy(sb, 0, out, 6 + rb.length, sb.length);
    return out;
  }
}
