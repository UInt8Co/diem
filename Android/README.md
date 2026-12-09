# Android device keys

`AndroidDeviceKeys` supplies destination-generated signing and encryption keys from Android
Keystore (API 31 or later). Persist the alias prefix and the wrapped seed. The signing alias (`prefix.sign`) is
ML-DSA-65 (Diem algorithm 5: 1,952-byte raw key from the SubjectPublicKeyInfo, 3,309-byte
signature, empty context) when the Keystore offers it, which needs Android 17 on a device whose
TEE runs KeyMint 5 or later. Otherwise it is hardware P-384 (algorithm 7: 97-byte SEC1 point,
SHA-384, 96-byte IEEE P1363 `r || s` in canonical low-S). `signingAlgorithm()` reports the code.
It never creates P-256. `restore` still accepts a legacy P-256 signing alias (algorithm 2) and
signs with it, so an existing app can re-seal and migrate. The signing alias is a device key;
wrap it with the `device` purpose and never as an identity key.

The encryption alias is `prefix.seal`, an AES-256-GCM Keystore key (same StrongBox and user
authentication options) that wraps a random 32-byte X-Wing seed. `generate` returns the keys;
persist `wrappedSeed()` next to the alias prefix and pass it to `restore(prefix, wrappedSeed)`.
The blob is `X-Wing public key (1,216) || iv (12) || ciphertext (32) || tag (16)`; the public
key is the GCM associated data and is stored in the clear so a restore can supply it before the
seed is known. The plaintext seed is scrubbed after the wrap and after each `open`.
`sealingPublicKey()` is the 1,216-byte X-Wing key. `open` picks by encapsulation length: 1,120
bytes unwraps the seed and opens with `XWingHPKE`; 65 bytes uses a legacy P-256 `prefix.wrap`
alias if one exists. A new `.wrap` alias is never created, and `restore(prefix)` (no seed)
restores a legacy device that has one. A key that requires per-operation authentication needs a
`SealedSeed.Authorizer` (BiometricPrompt with a CryptoObject) because wrapping and unwrapping are
key operations.

`XWingHPKE` supplies ephemeral post-quantum hybrid X-Wing (`ML-KEM-768 + X25519`, HPKE KEM
`0x647a`, HKDF-SHA256, AES-256-GCM) via BouncyCastle (`bcprov-jdk18on:1.83`) for
device-linking v2 recipient keys and sealing to X-Wing peers on API 31+. Call
`XWingHPKE.KeyPair.close()` when a linking session ends to scrub the seed.

Request StrongBox explicitly when required. Creation fails if the requested backend or key
purpose is unavailable: there is no silent software fallback. A key the Keystore reports at
`SECURITY_LEVEL_SOFTWARE` makes `generate` delete both aliases and throw, and a StrongBox
request that cannot be met (the documented StrongBox set has no ML-DSA and no P-384) throws
instead of retrying in the TEE. Read the protection level of the signing and sealing keys (`signingProtection`,
`sealingProtection`).
Keys that require per-operation authentication are used through the
application's biometric authorization flow.

`Scripts/verify-hpke-vectors.ts` opens Swift-sealed identity seeds with this receiver and
checks that it rejects context and key substitution. The X-Wing entries (`xwingSealed` in
`Tests/Vectors/identity-seed.json`) also need `BCPROV_JAR` set to `bcprov-jdk18on-1.83.jar`. It
needs a Java 17+ JDK and Deno, and exercises JCA software. `XWingHPKEVectors` also opens a
vector through a seed wrapped with a software AES key, and `SigningCodecVectors` checks the
P-384/P-256 DER-to-P1363 conversion and ML-DSA-65 key stripping on the JVM (it needs
`bcprov-jdk18on` on the class path). The instrumentation test covers real TEE/StrongBox
devices and needs a physical device.

Build the library with Gradle 8.11.1 (`gradle -p Android assembleDebug`) and run
`gradle -p Android connectedDebugAndroidTest` with a physical API 31+ device attached.
