// Independent WebCrypto verifier for the committed Diem v5 wire vectors.
// deno run --allow-read Scripts/verify-vectors.ts
function assert(condition: unknown): asserts condition {
  if (!condition) throw new Error("Vector assertion failed");
}
function assertThrows(body: () => unknown) {
  try { body(); } catch { return; }
  throw new Error("Malformed encoding was accepted");
}

function hex(s: string): Uint8Array {
  assert(s.length % 2 === 0 && /^[0-9a-f]*$/.test(s));
  return Uint8Array.from(s.match(/../g) ?? [], x => parseInt(x, 16));
}
function equal(a: Uint8Array, b: Uint8Array) { return a.length === b.length && a.every((v, i) => v === b[i]); }
async function hash(b: Uint8Array) { return new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(b))); }

type Value = bigint | string | Uint8Array | Value[] | Map<string | bigint, Value> | boolean | null;
function decode(input: Uint8Array): Value {
  assert(input.length <= 262144);
  let p = 0, items = 0;
  function byte() { assert(p < input.length); return input[p++]; }
  function read(depth: number): Value {
    assert(depth <= 16 && ++items <= 8192);
    const first = byte(), major = first >> 5, extra = first & 31;
    if (major === 7) { assert(extra >= 20 && extra <= 22); return extra === 22 ? null : extra === 21; }
    assert(major <= 5 && extra <= 27);
    let n = BigInt(extra);
    if (extra >= 24) {
      n = 0n;
      for (let i = 0; i < 1 << (extra - 24); i++) n = (n << 8n) | BigInt(byte());
      assert(n >= [24n, 256n, 65536n, 4294967296n][extra - 24]);
    }
    if (major === 0) return n;
    if (major === 1) return -1n - n;
    assert(n <= BigInt(input.length - p));
    if (major === 2 || major === 3) {
      const b = input.slice(p, p += Number(n));
      return major === 2 ? b : new TextDecoder("utf-8", { fatal: true }).decode(b);
    }
    if (major === 4) return Array.from({ length: Number(n) }, () => read(depth + 1));
    const map = new Map<string | bigint, Value>();
    let previous: Uint8Array | undefined;
    for (let i = 0; i < Number(n); i++) {
      const start = p;
      const decodedKey = read(depth + 1);
      assert(typeof decodedKey === "string" || typeof decodedKey === "bigint");
      const key = input.slice(start, p);
      if (previous) {
        let order = 0;
        const common = Math.min(previous.length, key.length);
        for (let j = 0; order === 0 && j < common; j++) order = previous[j] - key[j];
        if (order === 0) order = previous.length - key.length;
        assert(order < 0);
      }
      previous = key;
      map.set(decodedKey, read(depth + 1));
    }
    return map;
  }
  const result = read(0);
  assert(p === input.length);
  return result;
}

// Integer keys are Diem's; text keys are reverse-DNS application IDs, kept under "applications".
const applicationID = /^(?=.{1,253}$)[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
type Fields = Record<number, Value> & { applications: Map<string, Value> };
function record(v: Value, required: number): Fields {
  assert(v instanceof Map);
  const fields = { applications: new Map<string, Value>() } as Fields;
  for (const [key, value] of v) {
    if (typeof key === "string") { assert(applicationID.test(key)); fields.applications.set(key, value); }
    else { assert(key >= 0n); fields[Number(key)] = value; }
  }
  for (let key = 0; key < required; key++) assert(key in fields);
  return fields;
}
function bytes(v: Value): Uint8Array { assert(v instanceof Uint8Array); return v; }
function tagged(encoded: Uint8Array, tag: string, length: number, version = 3n) {
  const a = record(decode(encoded), length);
  assert(a[0] === tag && a[1] === version);
  return a;
}
// Integer-keyed signing records: purpose 1 is identity, 2 is device.
const algorithms = new Map<bigint, { format: string; alg: Algorithm | EcdsaParams & EcKeyImportParams }>([
  [1n, { format: "raw", alg: { name: "Ed25519" } }],
  [2n, { format: "raw", alg: { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } }],
  [5n, { format: "raw-public", alg: { name: "ML-DSA-65" } }],
  [7n, { format: "raw", alg: { name: "ECDSA", namedCurve: "P-384", hash: "SHA-384" } }],
  [8n, { format: "raw-public", alg: { name: "ML-DSA-87" } }],
]);
function signingKey(encodedKey: Uint8Array, purpose: bigint) {
  const key = record(decode(encodedKey), 5);
  assert(key[0] === "Diem/key" && key[1] === 3n && key[2] === purpose);
  const entry = algorithms.get(key[3] as bigint);
  assert(entry);
  return { ...entry, raw: bytes(key[4]) };
}
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_N = P256_N >> 1n;
function bytesToBigInt(b: Uint8Array): bigint {
  let n = 0n;
  for (const byte of b) n = (n << 8n) | BigInt(byte);
  return n;
}
function isCanonicalP256(sig: Uint8Array): boolean {
  if (sig.length !== 64) return false;
  const r = bytesToBigInt(sig.subarray(0, 32));
  const s = bytesToBigInt(sig.subarray(32, 64));
  return r > 0n && r < P256_N && s > 0n && s <= P256_HALF_N;
}
// Diem signs P-256 low-S. Fresh signatures (proofs) must be low-S; stored records (device
// certificates, profile content) may predate that and also verify high-S, exactly as stored.
type Policy = "fresh" | "stored";
function isAcceptedP256(sig: Uint8Array, policy: Policy): boolean {
  if (sig.length !== 64) return false;
  const r = bytesToBigInt(sig.subarray(0, 32));
  const s = bytesToBigInt(sig.subarray(32, 64));
  return r > 0n && r < P256_N && s > 0n && s <= (policy === "fresh" ? P256_HALF_N : P256_N - 1n);
}
// P-384 never had a high-S era: its signatures are low-S under every policy.
const P384_N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
function isCanonicalP384(sig: Uint8Array): boolean {
  if (sig.length !== 96) return false;
  const r = bytesToBigInt(sig.subarray(0, 48));
  const s = bytesToBigInt(sig.subarray(48, 96));
  return r > 0n && r < P384_N && s > 0n && s <= P384_N >> 1n;
}
async function verify(encodedKey: Uint8Array, purpose: bigint, message: Uint8Array, signature: Uint8Array, policy: Policy) {
  const { format, alg, raw } = signingKey(encodedKey, purpose);
  if (alg.name === "ECDSA") {
    const p384 = (alg as EcKeyImportParams).namedCurve === "P-384";
    if (!(p384 ? isCanonicalP384(signature) : isAcceptedP256(signature, policy))) return false;
  }
  const imported = await crypto.subtle.importKey(format as "raw", new Uint8Array(raw), alg, false, ["verify"]);
  return crypto.subtle.verify(alg, imported, new Uint8Array(signature), new Uint8Array(message));
}
async function verifySigned(encodedKey: Uint8Array, purpose: bigint, message: Uint8Array, signature: Uint8Array, policy: Policy) {
  assert(await verify(encodedKey, purpose, message, signature, policy));
  const tampered = message.slice(); tampered[tampered.length - 1] ^= 1;
  assert(!await verify(encodedKey, purpose, tampered, signature, policy));
}

const fixture = JSON.parse(await Deno.readTextFile(new URL("../Tests/Vectors/diem-v5.json", import.meta.url)));
assert(fixture.protocol === "Diem/v5" && applicationID.test(fixture.application));
for (const id of ["com", "Com.example", "1com.example", "com..example", "com.-example", "com.example-", "com.ex_ample"]) {
  assert(!applicationID.test(id));
}
for (const v of fixture.vectors) {
  const identityKey = hex(v.identityKey), deviceKey = hex(v.deviceKey);
  const identityID = hex(v.identityID), deviceID = hex(v.deviceID);
  assert(equal(await hash(identityKey), identityID) && equal(await hash(deviceKey), deviceID));
  // Each key serves one purpose.
  assertThrows(() => signingKey(identityKey, 2n));
  assertThrows(() => signingKey(deviceKey, 1n));

  const certificate = hex(v.certificateMessage);
  await verifySigned(identityKey, 1n, certificate, hex(v.certificateSignature), "stored");
  const c = tagged(certificate, "Diem/device", 7);
  assert(equal(bytes(c[2]), identityID) && c[3] === 1n && equal(bytes(c[4]), deviceKey));

  const content = hex(v.contentMessage);
  await verifySigned(deviceKey, 2n, content, hex(v.contentSignature), "stored");
  assert(!await verify(identityKey, 1n, content, hex(v.contentSignature), "stored"));
  const p = tagged(content, "Diem/profile-content", 10, 5n);
  assert(equal(bytes(p[2]), identityID) && p[3] === 1n && equal(bytes(p[4]), deviceID) && p[5] === 1n);
  // Integer keys are Diem's (9 holds the domains); the application's field is under its ID.
  assert(Array.isArray(p[9]) && p[9].length === 1 && p[9][0] === "vectors.example");
  assert(Object.keys(p).length === 11 && p.applications.size === 1);
  assert(equal(bytes(p.applications.get(fixture.application)!), new TextEncoder().encode("cross-language profile")));
  const profile = tagged(hex(v.profile), "Diem/profile", 5, 5n);
  assert(equal(bytes(profile[2]), identityKey));

  const proof = hex(v.proofMessage);
  await verifySigned(deviceKey, 2n, proof, hex(v.proofSignature), "fresh");
  const q = tagged(proof, "Diem/proof", 4, 4n);
  assert(equal(bytes(q[2]), identityID) && equal(bytes(q[3]), deviceID));
  // Exactly one application's value.
  assert(q.applications.size === 1);
  assert(equal(bytes(q.applications.get(fixture.application)!), new TextEncoder().encode("cross-language proof")));

  // P-256 only: the same records signed high-S, as before Diem enforced low-S.
  assert((v.highS !== undefined) === (v.algorithm === 2));
  if (v.highS) {
    const signatures = [hex(v.highS.certificateSignature), hex(v.highS.contentSignature), hex(v.highS.proofSignature)];
    assert(signatures.every(sig => !isCanonicalP256(sig)));
    // The stored profile is the vector's profile with only its signatures replaced.
    const stored = tagged(hex(v.highS.profile), "Diem/profile", 5, 5n);
    assert(equal(bytes(stored[2]), identityKey) && Array.isArray(stored[3]) && stored[3].length === 1);
    const storedCertificate = record(decode(bytes(stored[3][0])), 2);
    const storedContent = record(decode(bytes(stored[4])), 2);
    assert(equal(bytes(storedCertificate[0]), certificate) && equal(bytes(storedCertificate[1]), signatures[0]));
    assert(equal(bytes(storedContent[0]), content) && equal(bytes(storedContent[1]), signatures[1]));
    await verifySigned(identityKey, 1n, certificate, signatures[0], "stored");
    await verifySigned(deviceKey, 2n, content, signatures[1], "stored");
    assert(!await verify(identityKey, 1n, certificate, signatures[0], "fresh"));
    // The high-S proof is a fresh signature and is refused.
    const highSProof = record(decode(hex(v.highS.proof)), 2);
    assert(equal(bytes(highSProof[0]), proof) && equal(bytes(highSProof[1]), signatures[2]));
    assert(!await verify(deviceKey, 2n, proof, signatures[2], "fresh"));
    assert(await verify(deviceKey, 2n, proof, signatures[2], "stored"));
  }
}
for (const malformed of ["a200010002", "1800", "0000", "9fff"]) {
  assertThrows(() => decode(hex(malformed)));
}
// Records refuse keys that are neither unsigned integers nor application IDs.
for (const map of ["a12000", "a1614100", "a163636f6d00", "a1410000"]) {
  assertThrows(() => record(decode(hex(map)), 0));
}
console.log(`Verified ${fixture.vectors.length} Diem v5 vectors with WebCrypto.`);

// P-384 device under an ML-DSA-87 identity; its high-S twin fails under both policies.
const p384 = JSON.parse(await Deno.readTextFile(new URL("../Tests/Vectors/p384.json", import.meta.url)));
assert(p384.protocol === "Diem/v5");
for (const v of p384.vectors) {
  const identityKey = hex(v.identityKey), deviceKey = hex(v.deviceKey);
  assert(equal(await hash(identityKey), hex(v.identityID)) && equal(await hash(deviceKey), hex(v.deviceID)));
  assert(signingKey(identityKey, 1n).raw.length === 2592 && signingKey(deviceKey, 2n).raw.length === 97);
  const certificate = hex(v.certificateMessage), content = hex(v.contentMessage), proof = hex(v.proofMessage);
  assert(signingKey(deviceKey, 2n).alg.name === "ECDSA");
  for (const policy of ["stored", "fresh"] as Policy[]) {
    await verifySigned(identityKey, 1n, certificate, hex(v.certificateSignature), policy);
    await verifySigned(deviceKey, 2n, content, hex(v.contentSignature), policy);
    await verifySigned(deviceKey, 2n, proof, hex(v.proofSignature), policy);
    assert(isCanonicalP384(hex(v.contentSignature)) && isCanonicalP384(hex(v.proofSignature)));
    for (const [message, signature] of [[content, v.highS.contentSignature], [proof, v.highS.proofSignature]]) {
      assert(!isCanonicalP384(hex(signature)));
      // The twin is a valid ECDSA signature that Diem's low-S rule refuses.
      assert(!await verify(deviceKey, 2n, message, hex(signature), policy));
      const { raw, alg } = signingKey(deviceKey, 2n);
      const key = await crypto.subtle.importKey("raw", new Uint8Array(raw), alg, false, ["verify"]);
      assert(await crypto.subtle.verify(alg, key, new Uint8Array(hex(signature)), new Uint8Array(message)));
    }
  }
  // The profile and proof carry exactly those messages and signatures.
  const stored = tagged(hex(v.profile), "Diem/profile", 5, 5n);
  assert(equal(bytes(stored[2]), identityKey));
  const storedContent = record(decode(bytes(stored[4])), 2);
  assert(equal(bytes(storedContent[0]), content) && equal(bytes(storedContent[1]), hex(v.contentSignature)));
  const twin = tagged(hex(v.highS.profile), "Diem/profile", 5, 5n);
  assert(equal(bytes(record(decode(bytes(twin[4])), 2)[1]), hex(v.highS.contentSignature)));
  assert(equal(bytes(record(decode(hex(v.proof)), 2)[1]), hex(v.proofSignature)));
  assert(equal(bytes(record(decode(hex(v.highS.proof)), 2)[1]), hex(v.highS.proofSignature)));
}
console.log(`Verified ${p384.vectors.length} P-384 vectors with WebCrypto.`);

// Identity successions: both identity keys signed the statement; altered records fail.
const successions = JSON.parse(await Deno.readTextFile(new URL("../Tests/Vectors/identity-succession.json", import.meta.url)));
assert(successions.protocol === "Diem/identity-succession/1");
function openSuccession(encoded: Uint8Array) {
  assert(encoded.length <= successions.maximumBytes);
  const envelope = record(decode(encoded), 3);
  const statement = bytes(envelope[0]);
  const s = tagged(statement, "Diem/identity-succession", 4, 1n);
  const predecessor = bytes(s[2]), successor = bytes(s[3]);
  // Ed25519 (1) and P-256 (2) are legacy: never a successor.
  const legacy = (key: Uint8Array) => [1n, 2n].includes(record(decode(key), 5)[3] as bigint);
  assert(!equal(signingKey(predecessor, 1n).raw, signingKey(successor, 1n).raw) && !legacy(successor));
  return { statement, predecessor, successor, a: bytes(envelope[1]), b: bytes(envelope[2]) };
}
async function verifySuccession(encoded: Uint8Array) {
  const { statement, predecessor, successor, a, b } = openSuccession(encoded);
  return await verify(predecessor, 1n, statement, a, "fresh") && await verify(successor, 1n, statement, b, "fresh");
}
let largest = 0;
for (const v of successions.vectors) {
  const encoded = hex(v.record);
  largest = Math.max(largest, encoded.length);
  const s = openSuccession(encoded);
  assert(equal(s.statement, hex(v.statement)) && equal(s.predecessor, hex(v.predecessorKey)));
  assert(equal(s.successor, hex(v.successorKey)) && equal(s.a, hex(v.predecessorSignature)));
  assert(equal(s.b, hex(v.successorSignature)) && await verifySuccession(encoded));
  const tampered = s.statement.slice(); tampered[tampered.length - 1] ^= 1;
  assert(!await verify(s.predecessor, 1n, tampered, s.a, "fresh") && !await verify(s.successor, 1n, tampered, s.b, "fresh"));
}
assert(largest > 8192 && largest <= successions.maximumBytes);
for (const v of successions.invalid) {
  let accepted = false;
  try { accepted = await verifySuccession(hex(v.record)); } catch { accepted = false; }
  assert(!accepted);
}
console.log(`Verified ${successions.vectors.length} identity successions and ${successions.invalid.length} refused ones with WebCrypto.`);

// Identity seeds: BIP 39 English words over the entropy, HKDF-SHA256 seeds per algorithm.
const words = (await Deno.readTextFile(new URL("../Sources/Diem/PaperWords.swift", import.meta.url)))
  .split('"""')[1].trim().split(/\s+/);
const wordlist = new TextEncoder().encode(words.join("\n") + "\n");
assert(Array.from(await hash(wordlist), b => b.toString(16).padStart(2, "0")).join("")
  === "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
async function phrase(entropy: Uint8Array) {
  const bits = Array.from([...entropy, (await hash(entropy))[0]], b => b.toString(2).padStart(8, "0")).join("");
  return Array.from({ length: 24 }, (_, i) => words[parseInt(bits.slice(i * 11, i * 11 + 11), 2)]).join(" ");
}
const seeds = JSON.parse(await Deno.readTextFile(new URL("../Tests/Vectors/identity-seed.json", import.meta.url)));
assert(seeds.protocol === "Diem/identity-seed/1");
for (const v of seeds.vectors) {
  const entropy = hex(v.entropy);
  assert(await phrase(entropy) === v.phrase);
  const ikm = await crypto.subtle.importKey("raw", new Uint8Array(entropy), "HKDF", false, ["deriveBits"]);
  for (const code of [1n, 5n, 8n]) {
    const context = record(decode(hex(v.context[`${code}`])), 4);
    assert(context[0] === "Diem/identity-seed" && context[1] === 1n && context[2] === 1n && context[3] === code);
    const seed = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: new Uint8Array(hex(v.context[`${code}`])) }, ikm, 256));
    assert(equal(seed, hex(v.seed[`${code}`])));
    const identityKey = hex(v.identityKey[`${code}`]);
    const { raw } = signingKey(identityKey, 1n);
    if (code === 1n) {
      const pkcs8 = new Uint8Array([0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20, ...seed]);
      const key = await crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", true, ["sign"]);
      const x = (await crypto.subtle.exportKey("jwk", key)).x!;
      assert(equal(Uint8Array.from(atob(x.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0)), raw));
    } else {
      // WebCrypto cannot export an ML-DSA public key from its seed; sign and verify instead.
      const name = code === 5n ? "ML-DSA-65" : "ML-DSA-87";
      const key = await crypto.subtle.importKey("raw-seed" as "raw", seed, { name }, false, ["sign"]);
      const message = new TextEncoder().encode("identity seed");
      await verifySigned(identityKey, 1n, message,
        new Uint8Array(await crypto.subtle.sign({ name }, key, message)), "fresh");
    }
  }
}
console.log(`Verified ${seeds.vectors.length} identity seed vectors with WebCrypto.`);
