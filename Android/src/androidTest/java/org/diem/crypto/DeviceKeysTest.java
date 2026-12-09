package org.diem.crypto;

import static org.junit.Assert.*;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.UUID;
import org.junit.Test;

/** Run on an API 31+ physical device (ML-DSA needs Android 17 with KeyMint 5). Hardware
 * capability failures are test failures, not silent software fallbacks. StrongBox is a separate
 * explicitly requested run. */
public final class DeviceKeysTest {
  @Test public void deviceGeneratedKeysAndRestoration() throws Exception {
    String prefix = "diem-test-" + UUID.randomUUID();
    try {
      AndroidDeviceKeys keys = AndroidDeviceKeys.generate(prefix, false, false);
      assertTrue(keys.signingProtection != AndroidDeviceKeys.Protection.SOFTWARE);
      assertTrue(keys.wrappingProtection != AndroidDeviceKeys.Protection.SOFTWARE);
      int algorithm = keys.signingAlgorithm();
      assertTrue("never generates P-256", algorithm == 5 || algorithm == 7);
      assertFalse(Arrays.equals(keys.signingPublicKey(), keys.wrappingPublicKey()));
      byte[] message = new byte[] {1, 2, 3};
      assertSignature(algorithm, keys.signingPublicKey(), keys.sign(message));
      AndroidDeviceKeys restored = AndroidDeviceKeys.restore(prefix);
      assertEquals(algorithm, restored.signingAlgorithm());
      assertTrue(Arrays.equals(keys.signingPublicKey(), restored.signingPublicKey()));
      assertSignature(algorithm, restored.signingPublicKey(), restored.sign(message));
    } finally {
      java.security.KeyStore store = java.security.KeyStore.getInstance("AndroidKeyStore");
      store.load(null); store.deleteEntry(prefix + ".sign"); store.deleteEntry(prefix + ".wrap");
    }
  }

  /** A StrongBox request the device cannot meet must throw and leave no alias behind. */
  @Test public void strongBoxRequestNeverFallsBack() throws Exception {
    String prefix = "diem-test-" + UUID.randomUUID();
    try {
      AndroidDeviceKeys keys = AndroidDeviceKeys.generate(prefix, true, false);
      assertEquals(AndroidDeviceKeys.Protection.STRONGBOX, keys.signingProtection);
    } catch (java.security.GeneralSecurityException | RuntimeException unavailable) {
      java.security.KeyStore store = java.security.KeyStore.getInstance("AndroidKeyStore");
      store.load(null);
      assertFalse(store.containsAlias(prefix + ".sign"));
      assertFalse(store.containsAlias(prefix + ".wrap"));
    } finally {
      java.security.KeyStore store = java.security.KeyStore.getInstance("AndroidKeyStore");
      store.load(null); store.deleteEntry(prefix + ".sign"); store.deleteEntry(prefix + ".wrap");
    }
  }

  private static void assertSignature(int algorithm, byte[] publicKey, byte[] signature) {
    if (algorithm == 5) {
      assertEquals(1952, publicKey.length);
      assertEquals(3309, signature.length);
    } else {
      assertEquals(97, publicKey.length);
      assertEquals(0x04, publicKey[0]);
      assertEquals(96, signature.length);
      BigInteger s = new BigInteger(1, Arrays.copyOfRange(signature, 48, 96));
      assertTrue(s.signum() > 0 && s.compareTo(SigningCodec.P384_N.shiftRight(1)) <= 0);
    }
  }
}
