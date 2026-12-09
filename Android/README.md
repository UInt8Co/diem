# Android device keys

`AndroidDeviceKeys` supplies destination-generated P-256 signing and encryption keys from
Android Keystore (API 31 or later). Persist only the alias prefix. Its public keys use SEC1
uncompressed encoding, signing uses IEEE P1363 (canonical low-S), and opening uses the same
RFC 9180 suite and authenticated context as Diem's P-256 backend. An application backend
wraps these operations as Diem `PrivateKey` and `EncryptionPrivateKey` values with hardware
protection. The signing alias is a device key; wrap it with the `device` purpose and never
as an identity key. These Keystore keys are P-256, which is not post-quantum.

`XWingHPKE` supplies ephemeral post-quantum hybrid X-Wing (`ML-KEM-768 + X25519`, HPKE KEM
`0x647a`, HKDF-SHA256, AES-256-GCM) via BouncyCastle (`bcprov-jdk18on:1.83`) for
device-linking v2 recipient keys and sealing to X-Wing peers on API 31+. Call
`XWingHPKE.KeyPair.close()` when a linking session ends to scrub the seed.

Request StrongBox explicitly when required. Creation fails if the requested backend or key
purpose is unavailable. Read the protection level of **both** keys, and report software
keys as software. Keys that require per-operation authentication are used through the
application's biometric authorization flow.

`Scripts/verify-hpke-vectors.ts` opens Swift-sealed identity seeds with this receiver and
checks that it rejects context and key substitution. The X-Wing entries (`xwingSealed` in
`Tests/Vectors/identity-seed.json`) also need `BCPROV_JAR` set to `bcprov-jdk18on-1.83.jar`. It
needs a Java 17+ JDK and Deno, and exercises JCA software. The instrumentation test covers real TEE/StrongBox devices.

Build the library with Gradle 8.11.1 (`gradle -p Android assembleDebug`) and run
`gradle -p Android connectedDebugAndroidTest` with a physical API 31+ device attached.
