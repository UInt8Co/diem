// Signing keys: seed-derived ML-DSA-87 identities (Ed25519 restored for legacy ones),
// non-extractable WebCrypto devices (ML-DSA-65 where the browser has it, else P-384; stored
// P-256 devices still sign), verification of all five algorithms and the CryptoBackend
// callbacks a signing operation needs.
import {ed25519} from '@noble/curves/ed25519.js';
import {ml_dsa65, ml_dsa87} from '@noble/post-quantum/ml-dsa.js';

const bytes = value => new Uint8Array(value);
const fromHex = text => new Uint8Array(text.match(/../g).map(pair => parseInt(pair, 16)));
const prefix = new Uint8Array([48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32]);
const ML_DSA = 'ML-DSA-65';

/** Diem's wire codes for signing algorithms. */
export const ED25519 = 1, P256 = 2, ML_DSA_65 = 5, P384 = 7, ML_DSA_87 = 8;
const keyLengths = {[ED25519]: 32, [P256]: 65, [ML_DSA_65]: 1952, [P384]: 97, [ML_DSA_87]: 2592};
// The ML-DSA parameter sets by wire code: WebCrypto name, @noble/post-quantum and signature length.
const mlDSA = {
  [ML_DSA_65]: {name: 'ML-DSA-65', noble: ml_dsa65, signatureLength: 3309},
  [ML_DSA_87]: {name: 'ML-DSA-87', noble: ml_dsa87, signatureLength: 4627}
};
// Identity algorithms a seed derives: ML-DSA-87 for new identities, ML-DSA-65 and Ed25519 to restore.
const identityAlgorithms = [ED25519, ML_DSA_65, ML_DSA_87];

/** The signing algorithm of a raw public key, from its length, or undefined. */
export function signingAlgorithm(length) {
  return {32: ED25519, 65: P256, 1952: ML_DSA_65, 97: P384, 2592: ML_DSA_87}[length];
}

// ECDSA curve orders and their halves, big-endian.
const curves = {
  [P256]: {size: 32, hash: 'SHA-256', namedCurve: 'P-256',
    n: fromHex('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'),
    half: fromHex('7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8')},
  [P384]: {size: 48, hash: 'SHA-384', namedCurve: 'P-384',
    n: fromHex('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973'),
    half: fromHex('7fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9')}
};

const isZero = (buf, offset, size) => buf.subarray(offset, offset + size).every(byte => byte === 0);
function compare(buf, offset, target) {
  for(let i = 0; i < target.length; i++) {
    const diff = buf[offset + i] - target[i];
    if(diff !== 0) return diff;
  }
  return 0;
}

// Canonical raw r‖s: 1 <= r < n and 1 <= s <= floor(n / 2).
function isCanonical(algorithm, signature) {
  const {size, n, half} = curves[algorithm], sig = bytes(signature);
  return sig.length === 2 * size && !isZero(sig, 0, size) && compare(sig, 0, n) < 0 &&
    !isZero(sig, size, size) && compare(sig, size, half) <= 0;
}

function normalize(algorithm, signature) {
  const {size, n, half} = curves[algorithm], sig = bytes(signature);
  if(sig.length !== 2 * size || isZero(sig, 0, size) || compare(sig, 0, n) >= 0 ||
    isZero(sig, size, size) || compare(sig, size, n) >= 0) {
    throw new Error('Invalid ECDSA signature');
  }
  if(compare(sig, size, half) > 0) {
    let borrow = 0;
    for(let i = size - 1; i >= 0; i--) {
      const diff = n[i] - sig[size + i] - borrow;
      sig[size + i] = diff & 0xff;
      borrow = diff < 0 ? 1 : 0;
    }
  }
  return sig;
}

export const isCanonicalP256Signature = signature => isCanonical(P256, signature);
export const normalizeP256Signature = signature => normalize(P256, signature);
export const isCanonicalP384Signature = signature => isCanonical(P384, signature);
export const normalizeP384Signature = signature => normalize(P384, signature);

// SubtleCrypto.supports (WICG modern algorithms) reports ML-DSA; without it, assume none.
function supports(operation, algorithm) {
  try { return typeof SubtleCrypto !== 'undefined' && SubtleCrypto.supports?.(operation, algorithm) === true; }
  catch { return false; }
}

export async function importIdentity(raw) {
  const secret = bytes(raw), pkcs8 = new Uint8Array(48);
  try {
    if(secret.length !== 32) throw new Error('Invalid Ed25519 secret');
    pkcs8.set(prefix); pkcs8.set(secret, 16);
    return await crypto.subtle.importKey('pkcs8', pkcs8, 'Ed25519', false, ['sign']);
  } finally { secret.fill(0); pkcs8.fill(0); }
}

/**
 * An ML-DSA identity signer (`algorithm` ML_DSA_87, the default, or ML_DSA_65) from its
 * 32-byte FIPS 204 seed: a non-extractable WebCrypto key where the browser imports one, else
 * an object that keeps the seed, signs with @noble/post-quantum and wipes the seed on
 * `destroy()`.
 */
export async function importMLDSAIdentity(raw, algorithm = ML_DSA_87) {
  const seed = bytes(raw), parameters = mlDSA[algorithm];
  if(seed.length !== 32 || !parameters) { seed.fill(0); throw new Error('Invalid ML-DSA seed'); }
  const {name, noble} = parameters;
  let held;
  try {
    if(supports('importKey', name) && supports('sign', name)) {
      try { return await crypto.subtle.importKey('raw-seed', seed, name, false, ['sign']); }
      catch { /* Use the software signer. */ }
    }
    held = seed.slice();
  } finally { seed.fill(0); }
  return {
    algorithm: {name},
    async sign(message) {
      if(!held) throw new Error('Signer destroyed');
      const {secretKey, publicKey} = noble.keygen(held);
      try { return noble.sign(bytes(message), secretKey); }
      finally { secretKey.fill(0); publicKey.fill(0); }
    },
    destroy() { held?.fill(0); held = undefined; }
  };
}

/** An identity signer for a derived `secret` of `algorithm` (Ed25519, ML-DSA-65 or ML-DSA-87). */
export function importIdentitySigner(secret, algorithm) {
  return algorithm === ED25519 ? importIdentity(secret) : importMLDSAIdentity(secret, algorithm);
}

/** The raw public key of the identity seed `secret` for `algorithm` (Ed25519, ML-DSA-65 or ML-DSA-87). */
export async function identityPublicKey(secret, algorithm = ED25519) {
  const key = bytes(secret);
  try {
    if(key.length !== 32 || !identityAlgorithms.includes(algorithm)) throw new Error('Invalid identity secret');
    if(algorithm === ED25519) return ed25519.getPublicKey(key);
    const {secretKey, publicKey} = mlDSA[algorithm].noble.keygen(key);
    secretKey.fill(0);
    return publicKey;
  } finally { key.fill(0); }
}

/** Signs with a CryptoKey of any Diem algorithm, or an opaque signer; ECDSA comes back low-S. */
export async function sign(signer, message) {
  const data = bytes(message);
  if(typeof CryptoKey === 'undefined' || !(signer instanceof CryptoKey)) return bytes(await signer.sign(data));
  const {name, namedCurve} = signer.algorithm;
  if(name !== 'ECDSA') return bytes(await crypto.subtle.sign(name, signer, data));
  const algorithm = namedCurve === 'P-384' ? P384 : P256;
  return normalize(algorithm, await crypto.subtle.sign({name, hash: curves[algorithm].hash}, signer, data));
}

// ML-DSA always verifies with @noble/post-quantum, so every browser takes one path. ECDSA
// is strict: Diem passes only low-S signatures, normalizing a stored record's high-S P-256
// signature first.
export async function verify(key, message, signature) {
  const raw = bytes(key), sig = bytes(signature), data = bytes(message);
  const algorithm = signingAlgorithm(raw.length);
  if(mlDSA[algorithm]) {
    const {noble, signatureLength} = mlDSA[algorithm];
    try { return sig.length === signatureLength && noble.verify(sig, data, raw); } catch { return false; }
  }
  if(algorithm === ED25519) {
    const publicKey = await crypto.subtle.importKey('raw', raw, 'Ed25519', false, ['verify']);
    return crypto.subtle.verify('Ed25519', publicKey, sig, data);
  }
  if(!algorithm) throw new Error('Unsupported signing key');
  if(!isCanonical(algorithm, sig)) return false;
  const {namedCurve, hash} = curves[algorithm];
  const publicKey = await crypto.subtle.importKey('raw', raw, {name: 'ECDSA', namedCurve}, false, ['verify']);
  return crypto.subtle.verify({name: 'ECDSA', hash}, publicKey, sig, data);
}

/** Accepts a non-extractable ML-DSA-65, P-384 or stored P-256 device signing key. */
export function requireDevice(device) {
  const key = device?.privateKey, publicKey = device?.publicKey;
  const algorithm = publicKey instanceof Uint8Array ? signingAlgorithm(publicKey.length) : undefined;
  const valid = key?.type === 'private' && key.extractable === false && key.usages?.includes('sign') && (
    algorithm === ML_DSA_65 ? key.algorithm?.name === ML_DSA :
    (algorithm === P384 || algorithm === P256) && publicKey[0] === 4 && key.algorithm?.name === 'ECDSA' &&
      key.algorithm.namedCurve === curves[algorithm].namedCurve);
  if(!valid) throw new TypeError('Invalid non-extractable device key');
  return device;
}

export const deviceKeys = {
  /** ML-DSA-65 where SubtleCrypto.supports reports it, else ECDSA P-384; never extractable. */
  async generate() {
    if(supports('generateKey', ML_DSA) && supports('sign', ML_DSA)) {
      try {
        const pair = await crypto.subtle.generateKey(ML_DSA, false, ['sign']);
        return {privateKey: pair.privateKey, publicKey: bytes(await crypto.subtle.exportKey('raw-public', pair.publicKey))};
      } catch { /* Fall back to P-384. */ }
    }
    const pair = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-384'}, false, ['sign']);
    return {privateKey: pair.privateKey, publicKey: bytes(await crypto.subtle.exportKey('raw', pair.publicKey))};
  }
};

/** The raw key of a Diem identity-key encoding (ML-DSA-87, or ML-DSA-65 or Ed25519). */
export function rawIdentityKey(encoding) {
  const length = identityAlgorithms.includes(encoding?.[16]) ? keyLengths[encoding[16]] : 0;
  if(!length || encoding.length < length) throw new TypeError('Invalid identity key');
  return bytes(encoding).slice(-length);
}

export function signingBackend(identity, device) {
  requireDevice(device);
  return {
    random: count => crypto.getRandomValues(new Uint8Array(count)),
    publicKey: role => role === 'identity' ? rawIdentityKey(identity.publicKey) : device.publicKey,
    sign: (role, message) => sign(role === 'identity' ? identity.signer : device.privateKey, message),
    verify
  };
}
