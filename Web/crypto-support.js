// WebCrypto keys: Ed25519 identities from seeds, non-extractable P-256 devices and the
// CryptoBackend callbacks a signing operation needs.
import {ed25519} from '@noble/curves/ed25519.js';

const bytes = value => new Uint8Array(value);
const prefix = new Uint8Array([48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32]);
const P256_N = new Uint8Array([
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
]);
const P256_HALF_N = new Uint8Array([
  0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8
]);

function isZero32(buf, offset) {
  let acc = 0;
  for(let i = 0; i < 32; i++) acc |= buf[offset + i];
  return acc === 0;
}

function compare32(buf, offset, target) {
  for(let i = 0; i < 32; i++) {
    const diff = buf[offset + i] - target[i];
    if(diff !== 0) return diff;
  }
  return 0;
}

export function isCanonicalP256Signature(signature) {
  const sig = bytes(signature);
  return sig.length === 64 &&
    !isZero32(sig, 0) && compare32(sig, 0, P256_N) < 0 &&
    !isZero32(sig, 32) && compare32(sig, 32, P256_HALF_N) <= 0;
}

export function normalizeP256Signature(signature) {
  const sig = bytes(signature);
  if(sig.length !== 64 || isZero32(sig, 0) || compare32(sig, 0, P256_N) >= 0 ||
    isZero32(sig, 32) || compare32(sig, 32, P256_N) >= 0) {
    throw new Error('Invalid P-256 signature');
  }
  if(compare32(sig, 32, P256_HALF_N) > 0) {
    let borrow = 0;
    for(let i = 31; i >= 0; i--) {
      const diff = P256_N[i] - sig[32 + i] - borrow;
      sig[32 + i] = diff & 0xff;
      borrow = diff < 0 ? 1 : 0;
    }
  }
  return sig;
}

export async function importIdentity(raw) {
  const secret = bytes(raw), pkcs8 = new Uint8Array(48);
  try {
    if(secret.length !== 32) throw new Error('Invalid Ed25519 secret');
    pkcs8.set(prefix); pkcs8.set(secret, 16);
    return await crypto.subtle.importKey('pkcs8', pkcs8, 'Ed25519', false, ['sign']);
  } finally { secret.fill(0); pkcs8.fill(0); }
}

export async function identityPublicKey(secret) {
  const key = bytes(secret);
  try {
    if(key.length !== 32) throw new Error('Invalid Ed25519 secret');
    return ed25519.getPublicKey(key);
  } finally { key.fill(0); }
}

// Strict for P-256: Diem passes only low-S signatures, normalizing a stored record's
// high-S signature first.
export async function verify(key, message, signature) {
  const sig = bytes(signature);
  if(key.length !== 32 && !isCanonicalP256Signature(sig)) return false;
  const algorithm = key.length === 32 ? 'Ed25519' : {name: 'ECDSA', namedCurve: 'P-256'};
  const publicKey = await crypto.subtle.importKey('raw', bytes(key), algorithm, false, ['verify']);
  return crypto.subtle.verify(key.length === 32 ? 'Ed25519' : {name: 'ECDSA', hash: 'SHA-256'},
    publicKey, sig, bytes(message));
}

export function requireDevice(device) {
  const key = device?.privateKey;
  if(key?.type !== 'private' || key.extractable !== false || key.algorithm?.name !== 'ECDSA' ||
    key.algorithm.namedCurve !== 'P-256' || !key.usages.includes('sign') ||
    !(device.publicKey instanceof Uint8Array) || device.publicKey.length !== 65 || device.publicKey[0] !== 4) {
    throw new TypeError('Invalid non-extractable P-256 device');
  }
  return device;
}

export const deviceKeys = {
  async generate() {
    const pair = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, false, ['sign']);
    return {privateKey: pair.privateKey, publicKey: bytes(await crypto.subtle.exportKey('raw', pair.publicKey))};
  }
};

export function signingBackend(identity, device) {
  requireDevice(device);
  return {
    random: count => crypto.getRandomValues(new Uint8Array(count)),
    publicKey: role => role === 'identity' ? identity.publicKey.slice(-32) : device.publicKey,
    sign: async(role, message) => {
      const signature = bytes(await crypto.subtle.sign(
        role === 'identity' ? 'Ed25519' : {name: 'ECDSA', hash: 'SHA-256'},
        role === 'identity' ? identity.signer : device.privateKey, bytes(message)));
      return role === 'identity' ? signature : normalizeP256Signature(signature);
    },
    verify
  };
}

