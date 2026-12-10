# ``DiemSwiftCrypto``

A Diem crypto backend on Swift Crypto, with Secure Enclave and Keychain keys on Apple
platforms.

## Overview

``SwiftCryptoBackend`` generates ML-DSA-87 (identity) and ML-DSA-65 (device) signing keys
and X-Wing encryption keys in software, and restores ML-DSA keys from their 32-byte seeds;
all need OS 26 on Apple platforms. Legacy keys (Ed25519, P-256, X25519) and
P-384 are restored from their secrets, never generated.

## Apple hardware keys

On Apple platforms the module adds keys whose secret the application never holds. The
application stores only an opaque reference, and for a signing key also its algorithm.
Each creating call throws ``Diem/DiemError/unsupportedAlgorithm`` before OS 26.

- `PrivateKey.secureEnclave(for:accessControl:)` creates an ML-DSA-65 signing key inside
  the Secure Enclave (``Diem/KeyProtection/hardware``), for a device. Identity keys are
  software ML-DSA-87 keys derived from an ``Diem/IdentitySeed``, so they are recoverable.
  `PrivateKey(secureEnclaveReference:algorithm:for:)` restores one, or a legacy P-256 key
  stored before ML-DSA-65; the algorithm says which kind of reference was stored, and
  CryptoKit can trap on a reference restored as the wrong kind.
- The Secure Enclave holds no X-Wing keys, so
  `EncryptionPrivateKey.keychainXWing(accessControl:accessGroup:)` keeps a 32-byte X-Wing
  seed in a data-protection Keychain item that is never synchronized, under the caller's
  this-device-only access control (``Diem/KeyProtection/nonExportable``). The reference
  holds the item's name and the public key, so
  `EncryptionPrivateKey(keychainReference:accessGroup:)` reads no secret; each open reads
  the item and wipes Diem's copy of the seed.
  `EncryptionPrivateKey.removeKeychainKey(reference:accessGroup:)` deletes the item.
- `EncryptionPrivateKey(secureEnclaveReference:)` restores a legacy P-256 Secure Enclave
  encryption key only to open what was sealed to it, such as a stored
  ``Diem/SealedIdentitySeed``, and re-seal it to a Keychain X-Wing key. Diem no longer
  creates such keys.

## Topics

- ``SwiftCryptoBackend``
