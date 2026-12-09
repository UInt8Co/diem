# Android device keys

`AndroidDeviceKeys` supplies destination-generated signing and encryption keys from Android
Keystore (API 31 or later). Persist only the alias prefix. The signing alias (`prefix.sign`) is
ML-DSA-65 (Diem algorithm 5: 1,952-byte raw key from the SubjectPublicKeyInfo, 3,309-byte
signature, empty context) when the Keystore offers it, which needs Android 17 on a device whose
TEE runs KeyMint 5 or later. Otherwise it is hardware P-384 (algorithm 7: 97-byte SEC1 point,
SHA-384, 96-byte IEEE P1363 `r || s` in canonical low-S). `signingAlgorithm()` reports the code.
It never creates P-256. `restore` still accepts a legacy P-256 signing alias (algorithm 2) and
signs with it, so an existing app can re-seal and migrate. The signing alias is a device key;
wrap it with the `device` purpose and never as an identity key.

The encryption alias (`prefix.wrap`) is still a P-256 ECDH key that opens the same RFC 9180
suite as Diem's P-256 backend. It is not post-quantum.

`XWingHPKE` supplies ephemeral post-quantum hybrid X-Wing (`ML-KEM-768 + X25519`, HPKE KEM
`0x647a`, HKDF-SHA256, AES-256-GCM) via BouncyCastle (`bcprov-jdk18on:1.83`) for
device-linking v2 recipient keys and sealing to X-Wing peers on API 31+. Call
`XWingHPKE.KeyPair.close()` when a linking session ends to scrub the seed.

Request StrongBox explicitly when required. Creation fails if the requested backend or key
purpose is unavailable: there is no silent software fallback. A key the Keystore reports at
`SECURITY_LEVEL_SOFTWARE` makes `generate` delete both aliases and throw, and a StrongBox
request that cannot be met (the documented StrongBox set has no ML-DSA and no P-384) throws
instead of retrying in the TEE. Read the protection level of **both** keys.
Keys that require per-operation authentication are used through the
application's biometric authorization flow.

`Scripts/verify-hpke-vectors.ts` opens Swift-sealed identity seeds with this receiver and
checks that it rejects context and key substitution. It needs a Java 17+ JDK and Deno, and
exercises JCA software. `SigningCodecVectors` checks the P-384/P-256 DER-to-P1363 conversion
and ML-DSA-65 key stripping on the JVM (it needs `bcprov-jdk18on` on the class path). The
instrumentation test covers real TEE/StrongBox devices and needs a physical device.

Build the library with Gradle 8.11.1 (`gradle -p Android assembleDebug`) and run
`gradle -p Android connectedDebugAndroidTest` with a physical API 31+ device attached.
