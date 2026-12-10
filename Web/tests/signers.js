import {encode, Raw} from './cbor.js';

// Independent ECDSA low-S rules: orders and their halves, big-endian.
const fromHex = text => new Uint8Array(text.match(/../g).map(pair => parseInt(pair, 16)));
const curves = {
  65: {size: 32, hash: 'SHA-256', namedCurve: 'P-256',
    n: fromHex('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'),
    half: fromHex('7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8')},
  97: {size: 48, hash: 'SHA-384', namedCurve: 'P-384',
    n: fromHex('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973'),
    half: fromHex('7fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9')}
};
const curveNamed = name => Object.values(curves).find(curve => curve.namedCurve === name);
const isZero = (b, o, size) => b.subarray(o, o + size).every(byte => byte === 0);
const compare = (b, o, t) => { for(let i = 0; i < t.length; i++) if(b[o + i] !== t[i]) return b[o + i] - t[i]; return 0; };
export const isLowS = (curve, s) => s.length === 2 * curve.size && !isZero(s, 0, curve.size) &&
  compare(s, 0, curve.n) < 0 && !isZero(s, curve.size, curve.size) && compare(s, curve.size, curve.half) <= 0;
const normalize = (curve, raw) => {
  const s = new Uint8Array(raw), size = curve.size;
  if(s.length === 2 * size && compare(s, size, curve.half) > 0) {
    let borrow = 0;
    for(let i = size - 1; i >= 0; i--) { const d = curve.n[i] - s[size + i] - borrow; s[size + i] = d & 0xff; borrow = d < 0 ? 1 : 0; }
  }
  return s;
};
export const normalizeP256 = raw => normalize(curves[65], raw);

/** Independent Ed25519, P-256 and P-384 verification; ML-DSA keys need `diem.verify`. */
export async function verify(key, message, signature) {
  const sig = new Uint8Array(signature), raw = new Uint8Array(key), curve = curves[raw.length];
  if(raw.length === 32) {
    const publicKey = await crypto.subtle.importKey('raw', raw, 'Ed25519', false, ['verify']);
    return crypto.subtle.verify('Ed25519', publicKey, sig, new Uint8Array(message));
  }
  if(!curve) throw new Error('The independent verifier has no ML-DSA');
  if(!isLowS(curve, sig)) return false;
  const publicKey = await crypto.subtle.importKey('raw', raw, {name: 'ECDSA', namedCurve: curve.namedCurve}, false, ['verify']);
  return crypto.subtle.verify({name: 'ECDSA', hash: curve.hash}, publicKey, sig, new Uint8Array(message));
}

/** Signs with any Diem CryptoKey (ECDSA normalized low-S) or a seed identity's opaque signer. */
export async function sign(key, message) {
  const data = new Uint8Array(message);
  if(!(key instanceof CryptoKey)) return new Uint8Array(await key.sign(data));
  const {name, namedCurve} = key.algorithm;
  if(name !== 'ECDSA') return new Uint8Array(await crypto.subtle.sign(name, key, data));
  const curve = curveNamed(namedCurve);
  return normalize(curve, await crypto.subtle.sign({name, hash: curve.hash}, key, data));
}

const keyLength = {1: 32, 5: 1952, 8: 2592};
/** The raw key of a Diem identity encoding. */
export const rawIdentityKey = encoding => encoding.slice(-keyLength[encoding[16]]);

/** CryptoBackend callbacks; `mlDSA` verifies ML-DSA-65 and ML-DSA-87 (the runtime's `diem.verify`). */
export function signers(identity, device, mlDSA) {
  return {
    random: n => crypto.getRandomValues(new Uint8Array(n)),
    publicKey: role => role === 'identity' ? (identity ? rawIdentityKey(identity.publicKey) : new Uint8Array()) : device.publicKey,
    sign: (role, bytes) => sign(role === 'identity' ? identity.signer : device.privateKey, bytes),
    verify: (key, message, signature) => key.length === 1952 || key.length === 2592 ? mlDSA(key, message, signature) : verify(key, message, signature)
  };
}

/** A seed-derived (ML-DSA-87) identity with one generated (ML-DSA-65 or P-384) device. */
export async function owner(diem) {
  const seed = diem.seeds.generate().entropy;
  const identity = await diem.seeds.identity(seed);
  const device = await diem.deviceKeys.generate();
  return {...signers(identity, device, diem.verify), seed, identity, device};
}

const sha256 = async bytes => new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(bytes)));
const deviceAlgorithm = {32: 1, 65: 2, 97: 7, 1952: 5};
const deviceEncoding = device => new Uint8Array(encode({0: 'Diem/key', 1: 3, 2: 2,
  3: deviceAlgorithm[device.publicKey.length], 4: new Uint8Array(device.publicKey)}));
export const utf8 = text => new TextEncoder().encode(text);

/**
 * Independently signs a Diem v5 profile: an identity from `diem.seeds.identity` and devices
 * of any algorithm, the first device signing. `applications` maps IDs to CBOR values.
 */
export async function signProfile({identity, devices, domains = [], applications = {}, notBefore,
  lifetime = 86_400, deviceLifetime = 30 * 86_400, revision = 1, generation = 1, previous = new Uint8Array()}) {
  const identityID = await sha256(identity.publicKey);
  const certificates = [];
  for(const device of devices) {
    const message = encode({0: 'Diem/device', 1: 3, 2: identityID, 3: generation, 4: deviceEncoding(device),
      5: notBefore, 6: notBefore + deviceLifetime});
    certificates.push(new Uint8Array(encode({0: new Uint8Array(message), 1: await sign(identity.signer, message)})));
  }
  const content = encode({0: 'Diem/profile-content', 1: 5, 2: identityID, 3: generation,
    4: await sha256(deviceEncoding(devices[0])), 5: revision, 6: previous, 7: notBefore, 8: notBefore + lifetime,
    9: domains, ...Object.fromEntries(Object.entries(applications).map(([id, value]) => [id, new Raw(encode(value))]))});
  const signed = encode({0: new Uint8Array(content), 1: await sign(devices[0].privateKey, content)});
  return new Uint8Array(encode({0: 'Diem/profile', 1: 5, 2: identity.publicKey, 3: certificates, 4: new Uint8Array(signed)}));
}
