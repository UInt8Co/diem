package org.diem.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.math.ec.rfc7748.X25519;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

/** RFC 9180 base-mode HPKE for Diem's post-quantum hybrid suite:
 * (X-Wing [ML-KEM-768 + X25519, KEM 0x647a], HKDF-SHA256, AES-256-GCM), sequence zero.
 * Intended for ephemeral software keys such as device-link recipients; call {@link KeyPair#close()}
 * when a session ends to scrub the seed. */
public final class XWingHPKE {
  private XWingHPKE() {}

  public static final int SEED_BYTES = 32;
  public static final int PUBLIC_KEY_BYTES = 1216;
  public static final int ENC_BYTES = 1120;
  private static final int MLKEM_PUBLIC_KEY_BYTES = 1184;
  private static final int MLKEM_CIPHERTEXT_BYTES = 1088;
  private static final int MAX_PAYLOAD_BYTES = 262144;

  // draft-connolly-cfrg-xwing-kem domain separation label: "\.//^\"
  private static final byte[] XWING_LABEL = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
  // "HPKE" || KEM(0x647a) || KDF(0x0001) || AEAD(0x0002)
  private static final byte[] SUITE = {72, 80, 75, 69, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02};
  private static final byte[] VERSION = "HPKE-v1".getBytes(StandardCharsets.US_ASCII);

  /** Ephemeral X-Wing key pair backed by its 32-byte seed. Scrubs on {@link #close()}. */
  public static final class KeyPair implements AutoCloseable {
    private final byte[] seed;
    private final byte[] publicKey;
    private boolean closed;

    private KeyPair(byte[] seed, byte[] publicKey) {
      this.seed = seed;
      this.publicKey = publicKey;
    }

    /** 1,216-byte X-Wing public key ({@code pk_M || pk_X}). */
    public byte[] publicKey() {
      return publicKey.clone();
    }

    /** Opens a one-message HPKE box sealed to this key pair with {@code context}. */
    public byte[] open(byte[] enc, byte[] ciphertext, byte[] context)
        throws GeneralSecurityException {
      if (closed) throw new GeneralSecurityException("X-Wing key pair is closed");
      return XWingHPKE.open(seed, enc, ciphertext, context);
    }

    @Override
    public void close() {
      closed = true;
      clear(seed);
    }
  }

  /** One-message HPKE sealed box. */
  public static final class SealedBox {
    public final byte[] encapsulatedKey;
    public final byte[] ciphertext;

    public SealedBox(byte[] encapsulatedKey, byte[] ciphertext) {
      this.encapsulatedKey = encapsulatedKey;
      this.ciphertext = ciphertext;
    }
  }

  public static KeyPair generateKeyPair() throws GeneralSecurityException {
    byte[] seed = new byte[SEED_BYTES];
    new SecureRandom().nextBytes(seed);
    try {
      return new KeyPair(seed, publicKeyFromSeed(seed));
    } catch (GeneralSecurityException | RuntimeException e) {
      clear(seed);
      throw e;
    }
  }

  /** Derives the 1,216-byte X-Wing public key from a 32-byte seed. */
  public static byte[] publicKeyFromSeed(byte[] seed) throws GeneralSecurityException {
    if (seed == null || seed.length != SEED_BYTES) {
      throw new GeneralSecurityException("Invalid X-Wing seed length");
    }
    byte[] expanded = null, mlkemSeed = null, skX = null;
    try {
      expanded = expandSeed(seed);
      mlkemSeed = Arrays.copyOfRange(expanded, 0, 64);
      skX = Arrays.copyOfRange(expanded, 64, 96);
      MLKEMPrivateKeyParameters mlkemPrivate =
          new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, mlkemSeed, null);
      byte[] pkM = mlkemPrivate.getPublicKeyParameters().getEncoded();
      if (pkM.length != MLKEM_PUBLIC_KEY_BYTES) {
        throw new GeneralSecurityException("Unexpected ML-KEM-768 public key length");
      }
      byte[] pkX = new byte[X25519.POINT_SIZE];
      X25519.scalarMultBase(skX, 0, pkX, 0);
      return concat(pkM, pkX);
    } finally {
      clear(expanded);
      clear(mlkemSeed);
      clear(skX);
    }
  }

  /** Seals {@code plaintext} to a 1,216-byte X-Wing public key with {@code context} as info and AAD. */
  public static SealedBox seal(byte[] recipientPublicKey, byte[] plaintext, byte[] context)
      throws GeneralSecurityException {
    if (recipientPublicKey == null || plaintext == null || context == null) {
      throw new GeneralSecurityException("Missing HPKE parameter");
    }
    if (recipientPublicKey.length != PUBLIC_KEY_BYTES) {
      throw new GeneralSecurityException("Invalid X-Wing public key length");
    }
    if (plaintext.length > MAX_PAYLOAD_BYTES || context.length > MAX_PAYLOAD_BYTES) {
      throw new GeneralSecurityException("Envelope limit");
    }
    byte[] ekX = null, ssM = null, ssX = null, ss = null;
    byte[] schedule = null, secret = null, key = null, nonce = null;
    try {
      byte[] pkM = Arrays.copyOfRange(recipientPublicKey, 0, MLKEM_PUBLIC_KEY_BYTES);
      byte[] pkX = Arrays.copyOfRange(recipientPublicKey, MLKEM_PUBLIC_KEY_BYTES, PUBLIC_KEY_BYTES);

      SecureRandom random = new SecureRandom();
      MLKEMGenerator generator = new MLKEMGenerator(random);
      SecretWithEncapsulation mlkem =
          generator.generateEncapsulated(new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, pkM));
      byte[] ctM = mlkem.getEncapsulation();
      ssM = mlkem.getSecret();
      if (ctM.length != MLKEM_CIPHERTEXT_BYTES || ssM.length != 32) {
        throw new GeneralSecurityException("Unexpected ML-KEM-768 encapsulation output");
      }

      ekX = new byte[X25519.SCALAR_SIZE];
      random.nextBytes(ekX);
      byte[] ctX = new byte[X25519.POINT_SIZE];
      X25519.scalarMultBase(ekX, 0, ctX, 0);
      ssX = new byte[X25519.POINT_SIZE];
      if (!X25519.calculateAgreement(ekX, 0, pkX, 0, ssX, 0)) {
        throw new GeneralSecurityException("Invalid X25519 peer key");
      }

      ss = combine(ssM, ssX, ctX, pkX);
      schedule = keyScheduleContext(context);
      secret = extract(ss, "secret", new byte[0]);
      key = expand(secret, "key", schedule, 32);
      nonce = expand(secret, "base_nonce", schedule, 12);

      Cipher aead = Cipher.getInstance("AES/GCM/NoPadding");
      aead.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
      aead.updateAAD(context);
      return new SealedBox(concat(ctM, ctX), aead.doFinal(plaintext));
    } finally {
      clear(ekX); clear(ssM); clear(ssX); clear(ss);
      clear(schedule); clear(secret); clear(key); clear(nonce);
    }
  }

  /** Opens an X-Wing HPKE box using the recipient's 32-byte X-Wing seed. */
  public static byte[] open(byte[] recipientSeed, byte[] enc, byte[] ciphertext, byte[] context)
      throws GeneralSecurityException {
    if (recipientSeed == null || enc == null || ciphertext == null || context == null) {
      throw new GeneralSecurityException("Missing HPKE parameter");
    }
    if (recipientSeed.length != SEED_BYTES || enc.length != ENC_BYTES) {
      throw new GeneralSecurityException("Invalid X-Wing key or encapsulated key length");
    }
    if (ciphertext.length < 16 || ciphertext.length > MAX_PAYLOAD_BYTES || context.length > MAX_PAYLOAD_BYTES) {
      throw new GeneralSecurityException("Envelope limit");
    }
    byte[] expanded = null, mlkemSeed = null, skX = null, ssM = null, ssX = null, ss = null;
    byte[] schedule = null, secret = null, key = null, nonce = null;
    try {
      expanded = expandSeed(recipientSeed);
      mlkemSeed = Arrays.copyOfRange(expanded, 0, 64);
      skX = Arrays.copyOfRange(expanded, 64, 96);

      byte[] pkX = new byte[X25519.POINT_SIZE];
      X25519.scalarMultBase(skX, 0, pkX, 0);

      byte[] ctM = Arrays.copyOfRange(enc, 0, MLKEM_CIPHERTEXT_BYTES);
      byte[] ctX = Arrays.copyOfRange(enc, MLKEM_CIPHERTEXT_BYTES, ENC_BYTES);

      MLKEMPrivateKeyParameters mlkemPrivate =
          new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, mlkemSeed, null);
      ssM = new MLKEMExtractor(mlkemPrivate).extractSecret(ctM);
      if (ssM.length != 32) {
        throw new GeneralSecurityException("Unexpected ML-KEM-768 shared secret length");
      }

      ssX = new byte[X25519.POINT_SIZE];
      if (!X25519.calculateAgreement(skX, 0, ctX, 0, ssX, 0)) {
        throw new GeneralSecurityException("Invalid X25519 peer key");
      }

      ss = combine(ssM, ssX, ctX, pkX);
      schedule = keyScheduleContext(context);
      secret = extract(ss, "secret", new byte[0]);
      key = expand(secret, "key", schedule, 32);
      nonce = expand(secret, "base_nonce", schedule, 12);

      Cipher aead = Cipher.getInstance("AES/GCM/NoPadding");
      aead.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
      aead.updateAAD(context);
      return aead.doFinal(ciphertext);
    } finally {
      clear(expanded); clear(mlkemSeed); clear(skX);
      clear(ssM); clear(ssX); clear(ss);
      clear(schedule); clear(secret); clear(key); clear(nonce);
    }
  }

  private static byte[] expandSeed(byte[] seed) {
    SHAKEDigest shake = new SHAKEDigest(256);
    shake.update(seed, 0, seed.length);
    byte[] out = new byte[96];
    shake.doFinal(out, 0, out.length);
    return out;
  }

  private static byte[] combine(byte[] ssM, byte[] ssX, byte[] ctX, byte[] pkX) {
    SHA3Digest sha3 = new SHA3Digest(256);
    sha3.update(ssM, 0, ssM.length);
    sha3.update(ssX, 0, ssX.length);
    sha3.update(ctX, 0, ctX.length);
    sha3.update(pkX, 0, pkX.length);
    sha3.update(XWING_LABEL, 0, XWING_LABEL.length);
    byte[] out = new byte[32];
    sha3.doFinal(out, 0);
    return out;
  }

  private static byte[] keyScheduleContext(byte[] context) throws GeneralSecurityException {
    return concat(
        new byte[] {0},
        extract(new byte[0], "psk_id_hash", new byte[0]),
        extract(new byte[0], "info_hash", context));
  }

  private static byte[] extract(byte[] salt, String label, byte[] ikm)
      throws GeneralSecurityException {
    byte[] labeled = concat(VERSION, SUITE, label.getBytes(StandardCharsets.US_ASCII), ikm);
    try {
      return hmac(salt.length == 0 ? new byte[32] : salt, labeled);
    } finally {
      clear(labeled);
    }
  }

  private static byte[] expand(byte[] prk, String label, byte[] info, int length)
      throws GeneralSecurityException {
    if (length < 1 || length > 32) throw new GeneralSecurityException("HKDF length");
    byte[] labeled = concat(
        new byte[] {(byte) (length >> 8), (byte) length}, VERSION,
        SUITE, label.getBytes(StandardCharsets.US_ASCII), info, new byte[] {1});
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
    byte[] result = new byte[count];
    int offset = 0;
    for (byte[] input : inputs) {
      System.arraycopy(input, 0, result, offset, input.length);
      offset += input.length;
    }
    return result;
  }

  private static void clear(byte[] bytes) {
    if (bytes != null) Arrays.fill(bytes, (byte) 0);
  }
}
