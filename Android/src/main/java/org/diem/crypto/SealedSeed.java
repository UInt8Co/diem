package org.diem.crypto;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** An X-Wing seed wrapped by an AES-256-GCM key, with the X-Wing public key as associated data.
 * The blob is {@code publicKey (1216) || iv (12) || ciphertext (32) || tag (16)}: the public key
 * travels in the clear so a restore can supply the associated data before it has the seed.
 * Needs no Android classes; Keystore keys and software keys work alike. */
public final class SealedSeed {
  private SealedSeed() {}

  public static final int IV_BYTES = 12, TAG_BITS = 128;
  public static final int BLOB_BYTES = XWingHPKE.PUBLIC_KEY_BYTES + IV_BYTES + XWingHPKE.SEED_BYTES + TAG_BITS / 8;
  private static final String TRANSFORMATION = "AES/GCM/NoPadding";

  /** Lets an application authorize an initialised cipher, for example through BiometricPrompt
   * and a CryptoObject, when the Keystore key requires per-operation authentication. */
  public interface Authorizer {
    Cipher authorize(Cipher initialised) throws GeneralSecurityException;
  }

  /** Wraps {@code seed}; the IV is chosen by the key's provider (Keystore requires randomized encryption). */
  public static byte[] wrap(SecretKey key, byte[] seed, byte[] publicKey, Authorizer authorizer)
      throws GeneralSecurityException {
    if (seed == null || seed.length != XWingHPKE.SEED_BYTES
        || publicKey == null || publicKey.length != XWingHPKE.PUBLIC_KEY_BYTES) {
      throw new GeneralSecurityException("Invalid X-Wing seed or public key");
    }
    Cipher cipher = Cipher.getInstance(TRANSFORMATION);
    cipher.init(Cipher.ENCRYPT_MODE, key);
    if (authorizer != null) cipher = authorizer.authorize(cipher);
    byte[] iv = cipher.getIV();
    if (iv == null || iv.length != IV_BYTES) throw new GeneralSecurityException("Unexpected IV length");
    cipher.updateAAD(publicKey);
    byte[] sealed = cipher.doFinal(seed);
    byte[] blob = new byte[BLOB_BYTES];
    System.arraycopy(publicKey, 0, blob, 0, publicKey.length);
    System.arraycopy(iv, 0, blob, publicKey.length, IV_BYTES);
    System.arraycopy(sealed, 0, blob, publicKey.length + IV_BYTES, sealed.length);
    Arrays.fill(sealed, (byte) 0);
    return blob;
  }

  /** The 1,216-byte X-Wing public key carried by a blob. */
  public static byte[] publicKey(byte[] blob) throws GeneralSecurityException {
    if (blob == null || blob.length != BLOB_BYTES) throw new GeneralSecurityException("Invalid wrapped seed");
    return Arrays.copyOfRange(blob, 0, XWingHPKE.PUBLIC_KEY_BYTES);
  }

  /** Unwraps the seed and checks it derives the blob's public key. The caller scrubs the result. */
  public static byte[] unwrap(SecretKey key, byte[] blob, Authorizer authorizer)
      throws GeneralSecurityException {
    byte[] publicKey = publicKey(blob);
    int ivOffset = publicKey.length;
    Cipher cipher = Cipher.getInstance(TRANSFORMATION);
    cipher.init(Cipher.DECRYPT_MODE, key,
        new GCMParameterSpec(TAG_BITS, blob, ivOffset, IV_BYTES));
    if (authorizer != null) cipher = authorizer.authorize(cipher);
    cipher.updateAAD(publicKey);
    byte[] seed = cipher.doFinal(blob, ivOffset + IV_BYTES, blob.length - ivOffset - IV_BYTES);
    try {
      if (!Arrays.equals(publicKey, XWingHPKE.publicKeyFromSeed(seed))) {
        throw new GeneralSecurityException("Wrapped seed does not match its public key");
      }
      return seed;
    } catch (GeneralSecurityException | RuntimeException e) {
      Arrays.fill(seed, (byte) 0);
      throw e;
    }
  }
}
