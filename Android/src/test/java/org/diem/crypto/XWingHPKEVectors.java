package org.diem.crypto;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HexFormat;

/** Verifies Swift-generated X-Wing HPKE vectors and local X-Wing round trips. */
public final class XWingHPKEVectors {
  public static void main(String[] args) throws Exception {
    // Expected: seed, publicKey, enc, ciphertext, context, plaintext (hex).
    byte[][] v = Arrays.stream(args).map(HexFormat.of()::parseHex).toArray(byte[][]::new);
    if (v.length != 6) {
      throw new AssertionError("Expected seed, publicKey, enc, ciphertext, context, plaintext");
    }
    if (!Arrays.equals(v[1], XWingHPKE.publicKeyFromSeed(v[0]))) {
      throw new AssertionError("X-Wing public key derivation mismatch");
    }
    if (!Arrays.equals(v[5], XWingHPKE.open(v[0], v[2], v[3], v[4]))) {
      throw new AssertionError("X-Wing HPKE plaintext mismatch");
    }
    for (int index : new int[] {2, 3, 4}) {
      byte[][] wrong = v.clone();
      wrong[index] = v[index].clone();
      wrong[index][wrong[index].length - 1] ^= 1;
      try {
        XWingHPKE.open(v[0], wrong[2], wrong[3], wrong[4]);
        throw new AssertionError("Corrupted X-Wing box or transplanted context accepted");
      } catch (GeneralSecurityException expected) { }
    }
    // The Android sealing path: the Swift-sealed vector opens through a seed wrapped and
    // unwrapped with a software AES-256-GCM key (the Keystore key's stand-in).
    javax.crypto.KeyGenerator aes = javax.crypto.KeyGenerator.getInstance("AES");
    aes.init(256);
    javax.crypto.SecretKey wrapKey = aes.generateKey();
    byte[] blob = SealedSeed.wrap(wrapKey, v[0], v[1], null);
    if (blob.length != SealedSeed.BLOB_BYTES || !Arrays.equals(v[1], SealedSeed.publicKey(blob))) {
      throw new AssertionError("Wrapped seed layout mismatch");
    }
    byte[] unwrapped = SealedSeed.unwrap(wrapKey, blob, null);
    if (!Arrays.equals(v[5], XWingHPKE.open(unwrapped, v[2], v[3], v[4]))) {
      throw new AssertionError("Wrapped seed did not open the Swift vector");
    }
    Arrays.fill(unwrapped, (byte) 0);
    for (int index : new int[] {0, 1215, 1216, 1227, 1228, blob.length - 1}) {
      byte[] bad = blob.clone();
      bad[index] ^= 1;
      try {
        SealedSeed.unwrap(wrapKey, bad, null);
        throw new AssertionError("Tampered wrapped seed accepted at " + index);
      } catch (GeneralSecurityException expected) { }
    }
    try {
      SealedSeed.unwrap(aes.generateKey(), blob, null);
      throw new AssertionError("Wrapped seed opened with another key");
    } catch (GeneralSecurityException expected) { }
    // Local seal/open round-trip and low-order X25519 rejection.
    try (XWingHPKE.KeyPair pair = XWingHPKE.generateKeyPair()) {
      byte[] context = new byte[] {1, 2, 3, 4};
      byte[] message = new byte[] {9, 8, 7, 6};
      XWingHPKE.SealedBox box = XWingHPKE.seal(pair.publicKey(), message, context);
      if (!Arrays.equals(message, pair.open(box.encapsulatedKey, box.ciphertext, context))) {
        throw new AssertionError("X-Wing local round-trip mismatch");
      }
      byte[] zeroX = box.encapsulatedKey.clone();
      Arrays.fill(zeroX, 1088, 1120, (byte) 0);
      try {
        pair.open(zeroX, box.ciphertext, context);
        throw new AssertionError("All-zero X25519 encapsulated key accepted");
      } catch (GeneralSecurityException expected) { }
    }
  }
}
