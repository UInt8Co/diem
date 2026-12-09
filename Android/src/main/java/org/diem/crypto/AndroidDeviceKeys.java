package org.diem.crypto;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;

/** Separate signing and ECDH aliases generated on their destination device.
 * Requires Android 12/API 31 for PURPOSE_AGREE_KEY.
 *
 * <p>The signing alias is ML-DSA-65 (Diem code 5) when the Keystore offers it (Android 17,
 * KeyMint 5 or later), otherwise hardware P-384 (code 7). A legacy P-256 signing alias (code 2)
 * can be restored and used, never created.
 * No silent software fallback: a key the Keystore reports at {@code SECURITY_LEVEL_SOFTWARE} is
 * deleted and generation throws, and a StrongBox request that cannot be met throws instead of
 * falling back to the TEE. */
public final class AndroidDeviceKeys {
  public enum Protection { SOFTWARE, TRUSTED_ENVIRONMENT, STRONGBOX }
  private final PrivateKey signing, wrapping;
  private final PublicKey signingPublic, wrappingPublic;
  private final int algorithm;
  public final Protection signingProtection, wrappingProtection;

  private AndroidDeviceKeys(String prefix) throws GeneralSecurityException {
    KeyStore store = loadStore();
    signing = (PrivateKey) store.getKey(prefix + ".sign", null);
    wrapping = (PrivateKey) store.getKey(prefix + ".wrap", null);
    if (signing == null || wrapping == null) throw new GeneralSecurityException("Missing device keys");
    signingPublic = store.getCertificate(prefix + ".sign").getPublicKey();
    wrappingPublic = store.getCertificate(prefix + ".wrap").getPublicKey();
    algorithm = algorithm(signingPublic);
    signingProtection = protection(signing);
    wrappingProtection = protection(wrapping);
  }

  public static AndroidDeviceKeys restore(String prefix) throws GeneralSecurityException {
    return new AndroidDeviceKeys(prefix);
  }
  public static AndroidDeviceKeys generate(String prefix, boolean strongBox, boolean userAuthentication)
      throws GeneralSecurityException {
    if (Build.VERSION.SDK_INT < 31) throw new GeneralSecurityException("ECDH requires API 31");
    if (prefix.isEmpty() || prefix.length() > 128) throw new GeneralSecurityException("Invalid alias");
    KeyStore store = loadStore();
    if (store.containsAlias(prefix + ".sign") || store.containsAlias(prefix + ".wrap")) {
      throw new GeneralSecurityException("Device aliases already exist");
    }
    try {
      generateSigningKey(store, prefix + ".sign", strongBox, userAuthentication);
      generateWrappingKey(prefix + ".wrap", strongBox, userAuthentication);
      AndroidDeviceKeys keys = new AndroidDeviceKeys(prefix);
      if (keys.signingProtection == Protection.SOFTWARE || keys.wrappingProtection == Protection.SOFTWARE) {
        throw new GeneralSecurityException("Keystore generated a software key");
      }
      return keys;
    } catch (GeneralSecurityException | RuntimeException e) {
      store.deleteEntry(prefix + ".sign"); store.deleteEntry(prefix + ".wrap");
      throw e;
    }
  }

  private static KeyStore loadStore() throws GeneralSecurityException {
    KeyStore store = KeyStore.getInstance("AndroidKeyStore");
    try { store.load(null); } catch (Exception e) { throw new GeneralSecurityException(e); }
    return store;
  }

  /** ML-DSA-65 when the Keystore offers it, otherwise P-384; never P-256. The StrongBox flag is
   * kept on every attempt, so an unsatisfiable StrongBox request throws. */
  private static void generateSigningKey(KeyStore store, String alias, boolean strongBox, boolean auth)
      throws GeneralSecurityException {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance(
          KeyProperties.KEY_ALGORITHM_ML_DSA_65, "AndroidKeyStore");
      generator.initialize(keySpec(alias, KeyProperties.PURPOSE_SIGN, strongBox, auth).build());
      generator.generateKeyPair();
      return;
    } catch (NoSuchAlgorithmException | InvalidAlgorithmParameterException | ProviderException e) {
      // This Keystore or its KeyMint cannot make ML-DSA-65 (or StrongBox cannot): try P-384.
      store.deleteEntry(alias);
    }
    KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
    generator.initialize(keySpec(alias, KeyProperties.PURPOSE_SIGN, strongBox, auth)
        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp384r1"))
        .setDigests(KeyProperties.DIGEST_SHA384).build());
    generator.generateKeyPair();
  }
  private static void generateWrappingKey(String alias, boolean strongBox, boolean auth)
      throws GeneralSecurityException {
    KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
    generator.initialize(keySpec(alias, KeyProperties.PURPOSE_AGREE_KEY, strongBox, auth)
        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1")).build());
    generator.generateKeyPair();
  }
  private static KeyGenParameterSpec.Builder keySpec(String alias, int purpose, boolean strongBox, boolean auth) {
    KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(alias, purpose)
        .setIsStrongBoxBacked(strongBox).setUserAuthenticationRequired(auth);
    if (auth) spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
    return spec;
  }

  private static int algorithm(PublicKey key) throws GeneralSecurityException {
    if (key instanceof ECPublicKey) return SigningCodec.ecAlgorithm((ECPublicKey) key);
    SigningCodec.mlDsa65PublicKey(key.getEncoded()); // throws unless ML-DSA-65
    return SigningCodec.ML_DSA_65;
  }
  private static Protection protection(PrivateKey key) throws GeneralSecurityException {
    KeyInfo info = KeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore").getKeySpec(key, KeyInfo.class);
    switch (info.getSecurityLevel()) {
      case KeyProperties.SECURITY_LEVEL_STRONGBOX: return Protection.STRONGBOX;
      case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return Protection.TRUSTED_ENVIRONMENT;
      default: return Protection.SOFTWARE;
    }
  }

  /** Diem signing algorithm code: 5 (ML-DSA-65), 7 (P-384) or 2 (legacy P-256). */
  public int signingAlgorithm() { return algorithm; }

  /** 1,952 raw bytes (ML-DSA-65), or the 97-byte (P-384) or 65-byte (P-256) SEC1 point. */
  public byte[] signingPublicKey() throws GeneralSecurityException {
    if (algorithm == SigningCodec.ML_DSA_65) return SigningCodec.mlDsa65PublicKey(signingPublic.getEncoded());
    return SigningCodec.ecPublicKey((ECPublicKey) signingPublic, algorithm);
  }
  public byte[] wrappingPublicKey() throws GeneralSecurityException { return P256HPKE.encodePublicKey(wrappingPublic); }

  public byte[] sign(byte[] message) throws GeneralSecurityException {
    if (message.length > 262144) throw new GeneralSecurityException("Message limit");
    if (algorithm == SigningCodec.ML_DSA_65) {
      Signature signer = Signature.getInstance("ML-DSA-65"); // empty context: none is set
      signer.initSign(signing); signer.update(message);
      byte[] signature = signer.sign();
      if (signature.length != SigningCodec.ML_DSA_65_SIGNATURE_BYTES) {
        throw new GeneralSecurityException("ML-DSA-65 signature length");
      }
      return signature;
    }
    Signature signer = Signature.getInstance(algorithm == SigningCodec.P384 ? "SHA384withECDSA" : "SHA256withECDSA");
    signer.initSign(signing); signer.update(message);
    return SigningCodec.p1363(signer.sign(), algorithm);
  }
  public byte[] open(byte[] encapsulatedKey, byte[] ciphertext, byte[] context) throws GeneralSecurityException {
    return P256HPKE.open(wrapping, wrappingPublic, encapsulatedKey, ciphertext, context);
  }
}
