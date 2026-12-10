// Diem's web API. Applications that bundle Diem's modules into their own runtime reuse
// these declarations (see README.md, "Building an application runtime"). `DiemProfile`,
// `DiemDevice`, `DiemDeviceLinkOpened`, `DiemDeviceLinkApproval`, `DiemClient` and
// `createDiem` describe the standalone runtime's generic forms; applications declare their own.

/** Keys remain with the caller; callbacks belong to one operation only. */
export interface CryptoBackend {
  random(length: number): Uint8Array;
  /** Raw public bytes, whose length names the algorithm: ML-DSA-87 (2592, identities),
   * ML-DSA-65 (1952), SEC1 P-384 (97), or legacy Ed25519 (32) and SEC1 P-256 (65). Return an
   * empty identity key for device-only operations. */
  publicKey(role: 'identity' | 'device'): Uint8Array;
  /** ML-DSA-87 (4627 bytes), ML-DSA-65 (3309 bytes) or Ed25519; ECDSA as fixed-width r‖s
   * (P-384 with SHA-384, P-256 with SHA-256). */
  sign(role: 'identity' | 'device', bytes: number[]): Promise<Uint8Array>;
  /** Chooses the algorithm from the key length; the client's `verify` covers all five. */
  verify(key: number[], data: number[], signature: number[]): Promise<boolean>;
}

/** A certified device. Times are exact decimal strings; the ID is lowercase hex. */
export interface DiemDevice {
  id: string;
  /** The device's Diem public-key encoding. */
  key: Uint8Array;
  notBefore: string;
  expiresAt: string;
}
/** Verified, application-independent profile facts. All integers are exact decimal
 * strings; IDs are lowercase hex. */
export interface DiemProfile {
  id: string;
  generation: string;
  revision: string;
  notBefore: string;
  expiresAt: string;
  /** True when now < notBefore or now >= expiresAt. Signatures still verify. */
  lapsed: boolean;
  domains: string[];
  /** The ID of the device that signed this revision. */
  signer: string;
  devices: DiemDevice[];
  /** Every application field by reverse-DNS ID, as the canonical CBOR of its value. */
  applications: Record<string, Uint8Array>;
}

/** One HTTP exchange. The default transport is `hosting.fetchTransport()`. */
export interface HostingHTTPRequest {method: 'GET' | 'HEAD' | 'PUT'; url: string;
  headers: Record<string, string>; body: number[] | null}
export interface HostingHTTPResponse {status: number; headers: Record<string, string>;
  body: Uint8Array | number[]}
export type HostingTransport = (request: HostingHTTPRequest) => Promise<HostingHTTPResponse>;

/** A proof-of-work puzzle: find a nonce (1–64 bytes) so that SHA-256(input ‖ nonce) has at
 * least `requiredBits` leading zero bits. `input` already binds domain, label and identity. */
export interface HostingPuzzle {label: string; input: number[]; requiredBits: number}
export type HostingSolver = (puzzle: HostingPuzzle) => Promise<Uint8Array | number[]>;

/** A DNS label targets a child; "@" (canonical) or {apex: true} targets the apex. */
export type HostingTarget = string | {apex: true};
export interface HostingPolicy {
  domain: string; apex: boolean;
  /** Whether the host accepts `hosting.transfer`. */
  succession: boolean;
  /** Present only when the host serves child names. */
  names?: HostingNamesPolicy;
}
export interface HostingNamesPolicy {
  labelPattern: string; maxClaimsPerIdentity: number;
  maxUpdatesPerIdentityPerHour: number; claimGraceAfterExpiry: number;
  proofOfWork: {algorithm: 'sha256-leading-zero-bits-v1'; baseBits: number;
    bitsPerShorterCharacter: number; referenceLength: number};
}
export interface HostingPlanName {
  label: string;
  status: 'invalid' | 'taken' | 'held' | 'needsProof';
  /** Set for needsProof. 0 means no proof is needed. */
  requiredBits: number | null;
  /** Set for needsProof with requiredBits > 0. */
  puzzle: HostingPuzzle | null;
}
export interface HostingPublished {identity: string; revision: string; domains: string[]}

export interface HostingProblemError {
  type: 'hostingProblem'; code: string; status: number; detail: string;
  labels: {label: string; reason: string; requiredBits: number | null}[];
  retryAfter: number | null;
}
export interface HostingClientError {
  type: 'invalidLabel' | 'nameTaken' | 'unsolvable' | 'invalidProof' | 'noHostedName'
    | 'hostNotListed' | 'domainMismatch' | 'publishedMismatch' | 'invalidResponse'
    | 'unexpectedStatus' | 'tooLarge' | 'cancelled' | 'unsupportedAlgorithm'
    | 'successionUnsupported' | 'successionMismatch';
  /** Present for unexpectedStatus. */
  status?: number;
}

/** A platform-held signing key: ML-DSA-65 where WebCrypto has it, else ECDSA P-384 (a
 * stored legacy P-256 key still signs). Persist the CryptoKey by structured clone, never bytes. */
export interface DeviceKey {privateKey: CryptoKey; publicKey: Uint8Array}
/** An ML-DSA identity signer where WebCrypto cannot import the seed: it holds the derived
 * seed in memory and signs with @noble/post-quantum until `destroy()` wipes it. ML-DSA-87
 * for new identities; ML-DSA-65 only for one restored from its key. */
export interface SoftwareSigner {algorithm: {name: 'ML-DSA-87' | 'ML-DSA-65'}; sign(message: Uint8Array): Promise<Uint8Array>; destroy(): void}
/** The public key uses Diem's purpose-qualified encoding. `signer` is a non-extractable
 * CryptoKey (ML-DSA-87, or the restored identity's ML-DSA-65 or legacy Ed25519) or a
 * SoftwareSigner. */
export interface SeedIdentity {publicKey: Uint8Array; id: string; signer: CryptoKey | SoftwareSigner}

export interface Seeds {
  generate(): {words: string[]; entropy: Uint8Array};
  /** ASCII-case-insensitive BIP 39 words; rejects bad words, count or checksum. */
  restore(phrase: string): Uint8Array;
  words(entropy: Uint8Array | number[]): string[];
  /** Derives ML-DSA-87, or the algorithm of the optional identityPublicKey (a Diem encoding:
   * Ed25519 to restore a legacy identity, or ML-DSA-65); rejects a mismatch. */
  identity(entropy: Uint8Array | number[], identityPublicKey?: Uint8Array | number[]): Promise<SeedIdentity>;
  /** The succession from the seed's `predecessorKey` (a Diem identity encoding, usually its
   * legacy Ed25519 identity) to the seed's ML-DSA-87 identity, signed by both. Resolves only
   * after Diem verifies the record; rejects `identityMismatch` when the seed does not derive
   * `predecessorKey` or it is already the ML-DSA-87 identity. */
  succession(entropy: Uint8Array | number[], predecessorKey: Uint8Array | number[]): Promise<{record: Uint8Array; successor: SeedIdentity}>;
}

/** A verified identity succession: both identity IDs (lowercase hex) and Diem encodings. */
export interface IdentitySuccessionInfo {
  predecessor: string;
  successor: string;
  predecessorKey: Uint8Array;
  successorKey: Uint8Array;
}

export interface Hosting {
  /** fetch with redirect:'error', credentials:'omit', cache:'no-store',
   * referrerPolicy:'no-referrer', a timeout (default 15 s) combined with `signal`, and a
   * streamed 262,144-byte response cap. */
  fetchTransport(options?: {signal?: AbortSignal; timeout?: number}): HostingTransport;
  policy(domain: string, transport?: HostingTransport): Promise<HostingPolicy>;
  /** `identity` is the lowercase hex identity ID. Ownership of claimed names is a hint
   * from the name's current profile; the host decides at publication. Include "@" in
   * labels for the apex; its difficulty must be supplied by the host. */
  plan(domain: string, labels: string[], identity: string,
    transport?: HostingTransport): Promise<HostingPlanName[]>;
  plan(domain: string, target: {apex: true}, identity: string,
    transport?: HostingTransport): Promise<HostingPlanName[]>;
  /** GET the child or apex profile bytes; null on 404. Does not verify signatures. */
  profile(domain: string, target: HostingTarget, transport?: HostingTransport): Promise<number[] | null>;
  /** Built-in single-threaded solver (@noble/hashes SHA-256 with a cloned prefix state,
   * 8-byte big-endian counters from `start` stepping by `stride`), yielding to the event
   * loop between batches. Rejects with type 'cancelled' when `signal` aborts, or
   * 'unsolvable' when `puzzle.requiredBits` exceeds `maxBits` (default 28).
   * Also usable as a HostingSolver: `puzzle => hosting.solve(puzzle)`. */
  solve(puzzle: HostingPuzzle, options?: {signal?: AbortSignal; start?: number;
    stride?: number; maxBits?: number; onProgress?: (attempts: number) => void}): Promise<number[]>;
  /** PUT the exact signed bytes. `via` defaults to the first direct child in signed
   * order, then a listed apex. "@" or {apex: true} selects
   * https://<domain>/.well-known/diem/profile.cbor. A string can also select a formerly
   * held name for release. Proofs map wire labels (including "@") to nonce bytes;
   * a solver answers one proof-required refusal and retries once, failing fast with
   * 'unsolvable' when a host asks for more than `maxBits` (default 28).
   * Retry an unanswered PUT with the same saved bytes. */
  publish(domain: string, profile: Uint8Array | number[], options?: {via?: HostingTarget;
    proofs?: Record<string, number[]>; solver?: HostingSolver;
    transport?: HostingTransport; maxBits?: number}): Promise<HostingPublished>;
  /** Publishes `profile`, the successor's, and moves the names of the predecessor in
   * `succession` (an encoded identity succession, e.g. from `seeds.succession`) to it in one
   * request at a name the predecessor holds (`via`, default the profile's first child name,
   * then a listed apex). Rejects `successionUnsupported` before sending unless the host's
   * policy has `succession`, and `successionMismatch` unless the succession's successor is
   * the profile's identity. Proofs and solver as in `publish`, for the profile's new names.
   * The host verifies the succession; its refusals are `hostingProblem`s with the codes
   * `invalid-succession`, `succession-closed`, `identity-succeeded` and `legacy-algorithm`.
   * Retrying an accepted transfer with the same bytes succeeds again. */
  transfer(domain: string, profile: Uint8Array | number[], succession: Uint8Array | number[],
    options?: {via?: HostingTarget; proofs?: Record<string, number[]>; solver?: HostingSolver;
    transport?: HostingTransport; maxBits?: number}): Promise<HostingPublished>;
}

declare const deviceLinkSession: unique symbol;
export interface DeviceLinkSession {
  readonly [deviceLinkSession]: true;
  /** Releases the HPKE recipient, signer handle and WASM session; pending operations reject. */
  destroy(): void;
}
export interface DeviceLinkInspection {device: Uint8Array; label: string; verifies: number[]}
/** The joining side's result; applications extend it with their grant fields. */
export interface DeviceLinkOpened {
  profile: Uint8Array;
  domain: string;
  device: DeviceKey;
  /** The transferred 32-byte root, only when the approving device allowed it. Encrypt at rest. */
  seed?: Uint8Array;
}
export interface DiemDeviceLinkOpened extends DeviceLinkOpened {
  /** The grant's application fields by ID, as canonical CBOR values. */
  applications: Record<string, Uint8Array>;
}
export interface DiemDeviceLinkApproval {
  code: string;
  request: Uint8Array | number[];
  profile: Uint8Array | number[];
  domain: string;
  seed?: Uint8Array;
  /** At most 16 application fields by ID, each a canonical CBOR value. */
  applications?: Record<string, Uint8Array | number[]>;
}
/** `Open` is the arguments after the session; applications choose their own. */
export interface DeviceLink<Open extends unknown[], Opened extends DeviceLinkOpened, Approval> {
  /** Non-extractable ML-DSA-65 or P-384 device + fresh X-Wing HPKE recipient; safe in any worker realm. */
  begin(label: string): Promise<{request: Uint8Array; parameter: string; session: DeviceLinkSession}>;
  /** Consumes the session on success or failure. */
  open(session: DeviceLinkSession, ...args: Open): Promise<Opened>;
  /** Call after certifying and publishing the exact profile. Supplying seed transfers approval authority. */
  respond(input: Approval): Promise<Uint8Array>;
  /** Checks the QR digest before decoding the public request. Check verifies before certifying. */
  inspect(parameter: string, request: Uint8Array | number[]): Promise<DeviceLinkInspection>;
}

export interface DiemClient {
  /** Diem's LegacyCutoff.time, 1798761600 (2027-01-01T00:00:00Z) in Unix seconds. From then
   * on applications such as Blah refuse fresh proofs, authorities and successions from legacy
   * Ed25519 and P-256 keys; stored records still verify. Diem enforces no time rule here. */
  legacyCutoff: number;
  seeds: Seeds;
  /** ML-DSA-65 when `SubtleCrypto.supports` reports generate and sign for it, else P-384. */
  deviceKeys: {generate(): Promise<DeviceKey>};
  /** Verifies Ed25519, P-256, P-384 (low-S only), ML-DSA-65 and ML-DSA-87
   * (@noble/post-quantum), choosing by key length. */
  verify: CryptoBackend['verify'];
  hosting: Hosting;
  deviceLink: DeviceLink<[response: Uint8Array | number[]], DiemDeviceLinkOpened, DiemDeviceLinkApproval>;
  /** Verifies stored public profiles, including lapsed ones, without domain binding.
   * Callers own identity pinning and persistent generation/revision floors. */
  verifyProfile(encoding: number[] | Uint8Array, now: number, crypto: Pick<CryptoBackend, 'verify'>): Promise<DiemProfile>;
  /** Verifies an identity succession (at most 16,384 bytes): both signatures, distinct keys
   * and a non-legacy successor. It proves only that both keys signed; the application
   * decides whom it accepts it from and applies `legacyCutoff` itself. */
  verifyIdentitySuccession(encoding: number[] | Uint8Array, crypto: Pick<CryptoBackend, 'verify'>): Promise<IdentitySuccessionInfo>;
}
export function createDiem(wasmURL?: string | URL): Promise<DiemClient>;
