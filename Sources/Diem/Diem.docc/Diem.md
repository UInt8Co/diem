# ``Diem``

Portable identities: keys, signed messages, device-certified profiles and proofs.

## Overview

An identity is an identity key. The identity key certifies device keys, a certified
device signs the identity's profile content, and any certified device signs proofs of
application values on the identity's behalf.

```swift
var identity = try await BasicIdentity<ProfileRecord>(
  ProfileFields(domains: [DomainName("alice.example")]), using: backend)
try await identity.add(laptop.publicKey)
let proof = try await identity.prove(challenge)  // a Statement
try await proof.verify(against: identity.profile, using: backend)
```

### Records and applications

Every record is a canonical CBOR map; arrays contain lists only. Unsigned integer keys
are Diem's, and each record type exposes its field numbers as public static `cborKey…`
constants. Text keys are ``ApplicationID``s: reverse-DNS names such as
`com.example.notes`, each holding one application's field. Any other key type, or a text
key that is not a valid ID, is ``DiemError/invalidEncoding``. Required keys and types are
checked; unknown integer keys and every application field are accepted and retained when
a record is re-encoded. Applications write their fields in profile content, proofs and
device-link grants; other records only accept and retain them. Records with outer
envelopes (``SignedMessage``, ``DeviceCertificate``, ``IdentitySuccession``, ``Profile``,
``Proof``, and ``SealedIdentitySeed``) expose `checksum`, a SHA-256 ``Digest`` of their authenticated
fields and signatures that excludes unauthenticated outer envelope extension fields.
``CBOR/Record`` is the same shape for an application's own records. Tuple
encodings are not accepted, so identities and stored profiles require fresh state.

This is wire version 5: `Diem/profile` and `Diem/profile-content` are version 5 and
`Diem/proof` version 4. `Tests/Vectors/diem-v5.json` holds cross-language vectors, which
`Scripts/verify-vectors.ts` checks independently with WebCrypto. It is frozen: it holds the
only Ed25519 and P-256 signed records, and backends no longer generate those keys, so it
cannot be regenerated. New vectors go in their own files, written by `diem-vectors`:
`p384.json` (a P-384 device under an ML-DSA-87 identity, and its high-S twin, which must
fail) and `identity-succession.json` (successions, and altered records that must fail). `CDDL/diem.cddl` describes
every record in RFC 8610 CDDL, with the extension rules applications use to type their
own fields. CI checks it against the code: `CDDLSampleTests` writes encodings from Diem's
encoders, and altered ones its decoders reject, for `Scripts/check-cddl.rb`.

### Profiles, identities and proofs

``Profile``, ``Identity`` and ``Proof`` are protocols. A profile is a signed
``ProfileRecord`` and the application ``Profile/Content`` decoded from it; the
application chooses the ``ProfileFields`` that publish new content. Those fields are
signed directly in the profile content: Diem's integer keys hold the content header and
the domains, and each application's field sits under its ID, at most
``ProfileFields/maximumApplications`` of them. ``ProfileRecord`` and ``ProofRecord`` are
the default profile and proof, with uninterpreted fields and value.

Several applications can share one identity's profile. A profile type names the
``Profile/applications`` whose fields its content owns. Every path that publishes content
(`init(publishing:…)`, `Identity.updating`, and `enrolling` with content) goes through
`fields(for:over:)`, which replaces the domains and the owned fields and keeps every
other application's field and any Diem content key newer than this version verbatim.
`renewing`, `adding`, `removing` and `enrolling` without content re-sign all current
fields unchanged. A future Diem field that must not be re-signed blindly will come with a
version bump instead. ``ProfileRecord``'s content is its complete fields, so publishing
it replaces them all.

A proof signs exactly one application's value under that application's ID. A
``Statement`` is an application's typed value: `identity.prove(statement)` signs it, and
``StatementProof`` decodes it, refusing a proof made for another application. Diem signs
statements without checking them; an application that checks a statement first wraps
`prove`, and `requireLive(until:window:)` is the shared check that a short-lived challenge
expires within a signing window.

Every profile signs the ``DomainName`` list that serves it. A ``DomainNamedProfile``
states how many domains its kind lists and how its content lists other domains
(`content(_:replacingDomains:)`), and a verifier that fetched a profile from a domain
checks that the profile serves that domain. Domains are lowercase DNS names; callers fold
user input with `DomainName(normalizing:)`.

`init(verifying:using:)` decodes a profile and verifies its certificates and signature at
its own `notBefore`, which accepts a profile that has since lapsed, such as one a device
stored earlier. Callers that need a current profile check `validity.contains(now)`.

An ``Identity`` supplies a device's keys and current profile. Its operations sign and
return the next revision without storing it, so storage-backed identities adopt a
revision only once it is durable. ``BasicIdentity`` adopts each revision it publishes.

A profile lists at most ``ProfileRecord/maximumDevices`` (128) devices, but the byte bound
binds first. A decoder refuses an encoding over ``CBOR/maximumBytes`` (262,144 bytes), and
under an ML-DSA-87 identity each ML-DSA-65 device adds 6,681 bytes, its listed certificate
(a 1,952-byte device key and the identity's 4,627-byte signature among them), to the
6,090 bytes of the rest of a first revision, so a profile holds 38 ML-DSA-65 devices
(`MLDSA87Tests` measures these sizes). Signing
throws ``DiemError/invalidEncoding`` rather than return a profile, certificate or other
signed record that its own decoder would refuse. A renewal that does not prune devices can
hit this, so prune before the set grows that large.

### Keys

Every key serves one purpose, named in its encoding and therefore in its ID: an identity
key only certifies devices and signs successions (``IdentitySuccession``), a device key only signs profile content and proofs, and an
encryption key only opens what is sealed to it. Records accept a key only in the role its
``PublicKey/Purpose`` allows, and an identity refuses a device whose key material is its
own identity key.

New keys are post-quantum by default (``PublicKey/Purpose/defaultAlgorithm``): ML-DSA-87
for identity keys, ML-DSA-65 for device keys and X-Wing for encryption. An identity key
signs rarely and every device certificate and succession rests on it, so it takes the
strongest parameter set; device keys sign often, and ML-DSA-65 is what platform hardware
holds. ML-DSA-65 identity keys are valid and verify, but none is issued. Signing algorithm
codes share one sequence with encryption ones, so ML-DSA-87 is 8 (X-Wing holds 6).
P-384 (`PublicKey.Algorithm.p384`) is the signing fallback for hardware that cannot hold an
ML-DSA-65 key; it is not post-quantum and cannot be derived from a seed. Ed25519 and P-256
signing keys and X25519 and P-256 encryption keys are legacy (`isLegacy`) and not
post-quantum. Diem never issues them: a backend's generators and the key types'
`generate` throw ``DiemError/unsupportedAlgorithm`` for them, and a seed is never sealed to
a legacy recipient. They are still restored from their secrets and still verify and open,
so stored records keep verifying and existing identities can migrate.

``LegacyCutoff`` names 2027-01-01T00:00:00Z, the protocol-wide time from which
applications stop accepting fresh uses of legacy keys for the identities they choose. Diem
does not enforce it: stored records keep verifying after it.

Diem signs P-256 and P-384 ECDSA signatures canonical low-S (`1 <= s <= floor(n / 2)`),
which removes the `(r, s)` / `(r, n - s)` malleability, and refuses a signature whose length
does not match its key's algorithm. Before Diem enforced low-S, P-256 signers such as
WebCrypto and the Secure Enclave produced either form, and records signed then are still
stored and served. No P-384 record predates the rule, so P-384 signatures must be low-S
under every policy. Verification takes a ``SignaturePolicy``:

- ``SignaturePolicy/stored`` for records that are published or stored and verified again
  later — profile content and device certificates, so every ``Profile`` verification,
  including a device-link grant's profile. A high-S P-256 signature verifies exactly as
  stored; the record is never normalized or re-encoded. Such a record's `checksum` is
  therefore not unique to its signed content: anyone can produce its verifying twin.
- ``SignaturePolicy/fresh`` for signatures made for immediate verification: every
  ``Proof``, and so every challenge an application answers with one. A P-256 signature
  must be low-S.

`SignedMessage.verify(by:using:policy:)` is strict unless the caller names
``SignaturePolicy/stored``. Either way the backend receives only low-S P-256 and P-384 signatures,
so a ``CryptoBackend`` may refuse high-S ones.

A ``CryptoBackend`` supplies signatures, verification, encryption and the current time.
`DiemSwiftCrypto` provides one on Swift Crypto.

### Validity

Applications choose `profileLifetime` and `deviceLifetime` when creating or opening an
``Identity``. They control subsequent publication and certification by that instance.
Defaults remain one day for profiles and 30 days for certificates; those are defaults,
not protocol limits. Validity intervals must fit signed 64-bit Unix timestamps. Profile
content is bounded by its signing certificate, and only the identity key can extend
device certification. Verification checks the signed intervals at the requested time.

### Embedded Swift

The Foundation-free `Diem` target supports Swift 6.4 Embedded, including WebAssembly.
Supply a concrete ``CryptoBackend`` to identity initializers and verification methods
so the compiler can specialize their generic calls. The stored identity backend
remains type-erased. Platform cryptography belongs to the supplied backend;
`DiemSwiftCrypto` is a separate, non-Embedded integration.
Embedded executables using the CBOR decoder must link `swiftUnicodeDataTables` for
Swift's Unicode-aware text equality and hashing; unused table sections can be stripped.

## Recovering on another device

An ``IdentitySeed`` is the identity root. Its 24 BIP 39 English recovery words encode
32 bytes of entropy and a checksum. Parsing ignores ASCII case and whitespace and
rejects an incorrect word count, unknown words or a failed checksum.

`identityKey(_:using:)` derives an ML-DSA-87, ML-DSA-65 or Ed25519 identity key with
HKDF-SHA256, an empty salt, and canonical CBOR info `{0:"Diem/identity-seed",1:1,2:1,3:algorithm}`;
an ML-DSA key is FIPS 204 key generation from the 32 derived bytes. There is no default
algorithm. New identities use ML-DSA-87; Ed25519 derivation only restores an existing
legacy identity so it can migrate. P-256 and P-384 identity
derivation is unsupported. These are recovery words, not a BIP 39 wallet seed.
`identityKey(matching:using:)` checks the derived key against a trusted profile.
`Tests/Vectors/identity-seed.json` holds cross-language vectors: derivations, and seeds
sealed to X-Wing (`xwingSealed`, which the Android receiver opens) next to the older seeds
sealed to P-256, kept only to test opening.

``SealedIdentitySeed`` encrypts the entropy to an encryption key for storage or transfer.
The record `{0:"Diem/sealed-identity-seed",1:1,2:identity,3:recipient,4:encapsulatedKey,5:ciphertext}`
binds keys 0–3 as both HPKE info and AAD. Opening re-derives and checks the identity.
Sealing to a legacy recipient is refused; a seed sealed to one before still opens, so it
can be sealed again to a current key.
Recovery words are the backup; applications own encrypted seed custody and consent.

`Profile.enrolling(_:identityKey:removing:publishing:profileLifetime:deviceLifetime:using:)`
certifies a fresh device with the recovered identity key and preserves the signed
revision chain. `removing` revokes listed device IDs in the same revision, advancing the
generation once and certifying only the final set, even at the 128-device limit. It
rejects unknown IDs and removal of the fresh signer. `publishing` optionally replaces
the content; otherwise its fields are preserved. The caller obtains the latest trusted
profile, enforces its version floor, retains and publishes the new revision. Device keys
stay on their creating device.
``KeyProtection/nonExportable`` describes platform-held keys without claiming hardware
protection, such as non-extractable WebCrypto keys and software keys whose secret a
platform key store wraps; ``KeyProtection/hardware`` is for hardware stores such as the
Secure Enclave, whatever the curve.

## Replacing an identity key

An identity ID is the digest of its key, so a new key is a new identity. An
``IdentitySuccession`` states that one identity key (the predecessor) is replaced by
another (the successor): the statement `{0:"Diem/identity-succession",1:1,2:predecessor,3:successor}`
is signed by both keys, and the envelope carries the statement's exact bytes and the two
signatures. It is at most 16,384 bytes, which holds any predecessor with an ML-DSA-87
successor: Ed25519 to ML-DSA-87 takes 7,405 bytes and ML-DSA-87 to ML-DSA-87 14,531.
Verification requires two identity keys with different material, a
successor whose algorithm is not legacy, and both signatures under
``SignaturePolicy/fresh``; a recorded succession keeps verifying the same way later. The
tag separates the statement from `Diem/device`, the only other message an identity key
signs, so neither record's signature can be taken for the other.

`IdentitySeed.succession(of:using:)` moves a seed-derived legacy identity to the seed's
ML-DSA-87 identity: it derives both keys, checks the predecessor, signs the succession and
returns it with the successor key, which then certifies a new device for the successor's
first profile.

The record proves only that both keys signed. It does not prove that they share a seed,
and once the predecessor's algorithm is broken its signature proves nothing. A succession
therefore carries no authority of its own, whatever kind of identity it names: the
application decides who may accept it, through which channel (a home server, a hosting
service, a profile field) and until when, for example refusing legacy predecessors from
``LegacyCutoff``. Diem applies no time rule to it.

## Linking a device

A new device joins an identity by QR code without the identity key leaving the approving
device, unless the approver chooses to transfer custody. The new device makes a
``DeviceLinkRequest`` (its device key, an ephemeral X-Wing post-quantum hybrid recipient
key, a display label and the algorithms it can verify) and shows its ``DeviceLinkCode``,
the request's digest and a 32-byte secret, as a QR code. X-Wing is the only recipient: a
request naming any other key is refused when encoded or decoded, and a backend without
X-Wing cannot link. The application chooses the QR URL and its parameter name;
Diem supplies the code's strict base64url `parameter`. The request itself travels over any
channel; the approver checks the received bytes with `matches(_:)` and calls
`requireCompatible(identityKey:device:)` before certifying the device and publishing the
new revision.

The approver then seals a ``DeviceLinkGrant``: the exact published profile, the domain it
was published at, optionally the ``SealedIdentitySeed`` sealed to the request's recipient,
and application fields under their IDs, which Diem does not interpret or restrict. A
``DeviceLinkResponse`` is the grant sealed with HPKE whose info and associated data are
the ``DeviceLinkContext``, so only the device that scanned the code can open it. Records
are tagged `Diem/device-link-request`, `-code`, `-context` and `-grant`, version 2.
Requests, codes and contexts are bounded to 4,096 bytes, which holds an ML-DSA-65 device
with its X-Wing recipient and a 64-byte label. A response is bounded to 262,144 bytes,
Diem's CBOR limit, and a grant to that less the X-Wing encapsulation, the tag and the
framing (260,992), enough for an ML-DSA-87 identity's profile of 37 ML-DSA-65 devices with
a sealed seed (5,064 bytes).
Failures of these records are ``DiemError/invalidDeviceLink``.

The approver's identity and device may still be legacy keys: an existing Ed25519 identity
links a new ML-DSA-65 or P-384 device, provided the new device can verify the identity's
and the signer's algorithms.

`seal` and `open` decode the grant's profile as a caller-chosen ``DomainNamedProfile``
and verify it at the given time: its signatures and validity, that it lists the grant's
domain, that it certifies the request's device in its current generation with a
certificate valid at that time, that the new device can verify its keys' algorithms, and
that a sealed seed belongs to its identity and the request's recipient. Applications pass
their own acceptance rules, such as the kind of profile a device may join or which
application fields a grant may carry without a seed, as the `accept` closure. It receives
the verified profile and the grant, and runs before any seed is opened.

## Topics

### Identities

- ``Identity``
- ``BasicIdentity``
- ``Profile``
- ``ProfileRecord``
- ``ProfileFields``
- ``DomainNamedProfile``
- ``DomainName``
- ``DeviceCertificate``
- ``Proof``
- ``ProofRecord``
- ``Statement``
- ``StatementProof``
- ``ApplicationID``

### Device linking

- ``DeviceLinkRequest``
- ``DeviceLinkCode``
- ``DeviceLinkContext``
- ``DeviceLinkGrant``
- ``DeviceLinkResponse``

### Identity and device keys

- ``IdentityPublicKey``
- ``IdentityPrivateKey``
- ``DevicePublicKey``
- ``DevicePrivateKey``
- ``IdentitySeed``
- ``SealedIdentitySeed``
- ``IdentitySuccession``

### Cryptographic primitives

- ``PublicKey``
- ``PrivateKey``
- ``SignedMessage``
- ``SignaturePolicy``
- ``P256Signature``
- ``P384Signature``
- ``LegacyCutoff``
- ``EncryptionPublicKey``
- ``EncryptionPrivateKey``
- ``SealedBox``
- ``KeyProtection``
- ``CryptoBackend``

### Encoding

- ``CBOR``
- ``Base64URL``
- ``Digest``
- ``SHA2``
- ``Validity``
- ``DiemError``
