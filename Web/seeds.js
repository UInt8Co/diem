// BIP 39 recovery words and Diem identity-seed derivation (ML-DSA-87 for new identities,
// Ed25519 and ML-DSA-65 to restore existing ones), checked against Diem's
// Tests/Vectors/identity-seed.json, and the succession from a seed's legacy identity to its
// ML-DSA-87 identity, checked against Tests/Vectors/identity-succession.json.
import {sha256} from '@noble/hashes/sha2.js';
import {bytes as bridgeBytes} from './bytes.js';
import {ED25519, ML_DSA_65, ML_DSA_87, identityPublicKey, importIdentitySigner, sign, verify} from './crypto-support.js';
import {seedWords} from './seed-words.js';

// Canonical CBOR {0:"Diem/identity-seed", 1:1, 2:1, 3:algorithm}: the HKDF info.
const context = algorithm => new Uint8Array([
  0xa4, 0, 0x72, 0x44, 0x69, 0x65, 0x6d, 0x2f, 0x69, 0x64, 0x65, 0x6e, 0x74,
  0x69, 0x74, 0x79, 0x2d, 0x73, 0x65, 0x65, 0x64, 1, 1, 2, 1, 3, algorithm
]);
/** The HKDF info of Ed25519 identities. */
export const identityContext = context(ED25519);
/** The HKDF info of ML-DSA-65 identities; `mlDSAIdentityContext` is its earlier name. */
export const mlDSA65IdentityContext = context(ML_DSA_65), mlDSAIdentityContext = mlDSA65IdentityContext;
/** The HKDF info of ML-DSA-87 identities, the algorithm of new ones. */
export const mlDSA87IdentityContext = context(ML_DSA_87);
// Canonical CBOR {0:"Diem/key", 1:3, 2:1 (identity), 3:algorithm, 4:raw}, up to the raw bytes.
const keyPrefix = (algorithm, length) => new Uint8Array([
  0xa5, 0, 0x68, 0x44, 0x69, 0x65, 0x6d, 0x2f, 0x6b, 0x65, 0x79, 1, 3, 2, 1, 3, algorithm, 4,
  ...(length < 256 ? [0x58, length] : [0x59, length >> 8, length & 0xff])
]);
// Canonical CBOR byte-string heads; Diem's records stay under 65,536 bytes.
const bstr = value => {
  const n = value.length;
  return [...(n < 24 ? [0x40 | n] : n < 256 ? [0x58, n] : [0x59, n >> 8, n & 0xff]), ...value];
};
// {0:"Diem/identity-succession", 1:1, 2:predecessor, 3:successor}: the bytes both keys sign.
const successionStatement = (predecessor, successor) => new Uint8Array([
  0xa4, 0, 0x78, 0x18, ...new TextEncoder().encode('Diem/identity-succession'), 1, 1,
  2, ...bstr(predecessor), 3, ...bstr(successor)
]);
// {0:statement, 1:predecessor's signature, 2:successor's signature}.
const successionRecord = (statement, first, second) => new Uint8Array([
  0xa3, 0, ...bstr(statement), 1, ...bstr(first), 2, ...bstr(second)
]);
const indices = new Map(seedWords.map((word, index) => [word, index]));

function requireEntropy(value) {
  if(!(value instanceof Uint8Array || Array.isArray(value)) || value.length !== 32) {
    throw new TypeError('Invalid identity seed');
  }
  for(const byte of value) {
    if(!Number.isInteger(byte) || byte < 0 || byte > 255) throw new TypeError('Invalid identity seed');
  }
}

function words(entropy) {
  requireEntropy(entropy);
  const input = new Uint8Array(entropy);
  let checksum, accumulator = 0, bits = 0;
  try {
    checksum = sha256(input);
    const result = [];
    for(let i = 0; i < 33; i++) {
      accumulator = (accumulator << 8) | (i === 32 ? checksum[0] : input[i]);
      bits += 8;
      if(bits >= 11) {
        bits -= 11;
        result.push(seedWords[accumulator >>> bits]);
        accumulator &= (1 << bits) - 1;
      }
    }
    return result;
  } finally { input.fill(0); checksum?.fill(0); accumulator = bits = 0; }
}

function restore(phrase) {
  if(typeof phrase !== 'string') throw new TypeError('Invalid recovery words');
  const decoded = new Uint8Array(33);
  const entropy = decoded.subarray(0, 32);
  let checksum, word = '', count = 0, accumulator = 0, bits = 0, offset = 0;
  const consume = () => {
    if(word === '') return;
    const index = indices.get(word);
    word = '';
    if(++count > 24 || index === undefined) throw new Error('invalidEncoding');
    accumulator = (accumulator << 11) | index;
    bits += 11;
    while(bits >= 8) { bits -= 8; decoded[offset++] = accumulator >>> bits; }
    accumulator &= (1 << bits) - 1;
  };
  try {
    // Consume ASCII words directly, without copying the whole recovery phrase.
    for(let i = 0; i < phrase.length; i++) {
      const code = phrase.charCodeAt(i);
      if(code === 0x20 || (code >= 0x09 && code <= 0x0d)) consume();
      else word += code >= 0x41 && code <= 0x5a ? String.fromCharCode(code | 0x20) : phrase[i];
    }
    consume();
    if(count !== 24) throw new Error('invalidEncoding');
    checksum = sha256(entropy);
    if(checksum[0] !== decoded[32]) throw new Error('invalidEncoding');
    return entropy.slice();
  } finally { decoded.fill(0); checksum?.fill(0); word = phrase = ''; accumulator = bits = 0; }
}

/**
 * The `seeds` API. `exports` are the client's BridgeJS exports; only `succession` uses them,
 * to verify its record with Diem's `verifyIdentitySuccession` before returning it.
 */
export function seeds(exports) {
  const api = {
    generate() {
      const entropy = new Uint8Array(32);
      let returned = false;
      try {
        crypto.getRandomValues(entropy);
        const result = {words: words(entropy), entropy};
        returned = true;
        return result;
      } finally { if(!returned) entropy.fill(0); }
    },
    restore,
    words,
    async identity(entropy, expected) {
      requireEntropy(entropy);
      // An expected key names its algorithm (byte 16 of the encoding); new identities are ML-DSA-87.
      const algorithm = expected == null ? ML_DSA_87 : expected[16];
      if(algorithm !== ED25519 && algorithm !== ML_DSA_65 && algorithm !== ML_DSA_87) throw new Error('identityMismatch');
      const input = new Uint8Array(entropy);
      let baseKey, secret;
      try {
        baseKey = await crypto.subtle.importKey('raw', input, 'HKDF', false, ['deriveBits']);
        secret = new Uint8Array(await crypto.subtle.deriveBits({name: 'HKDF', hash: 'SHA-256',
          salt: new Uint8Array(), info: context(algorithm)}, baseKey, 256));
        const raw = await identityPublicKey(secret, algorithm);
        const head = keyPrefix(algorithm, raw.length);
        const publicKey = new Uint8Array(head.length + raw.length);
        publicKey.set(head); publicKey.set(raw, head.length);
        if(expected != null && (!(expected instanceof Uint8Array || Array.isArray(expected)) ||
          expected.length !== publicKey.length || !publicKey.every((byte, index) => byte === expected[index]))) {
          throw new Error('identityMismatch');
        }
        const id = Array.from(sha256(publicKey), byte => byte.toString(16).padStart(2, '0')).join('');
        const signer = await importIdentitySigner(secret, algorithm);
        return {publicKey, id, signer};
      } finally { input.fill(0); secret?.fill(0); baseKey = undefined; }
    },
    /**
     * The succession from the seed's `predecessorKey` (a Diem identity encoding, usually its
     * legacy Ed25519 identity) to the seed's ML-DSA-87 identity, signed by both and verified
     * by Diem. Returns the record's encoding and the successor identity.
     */
    async succession(entropy, predecessorKey) {
      if(!(predecessorKey instanceof Uint8Array || Array.isArray(predecessorKey))) throw new TypeError('Invalid identity key');
      let predecessor, successor, returned = false;
      try {
        predecessor = await api.identity(entropy, predecessorKey);
        successor = await api.identity(entropy);
        if(predecessor.id === successor.id) throw new Error('identityMismatch');
        const statement = successionStatement(predecessor.publicKey, successor.publicKey);
        const record = successionRecord(statement, await sign(predecessor.signer, statement),
          await sign(successor.signer, statement));
        const verified = await exports.verifyIdentitySuccession(bridgeBytes(record, 'identity succession', 16_384), {verify});
        if(verified.predecessor !== predecessor.id || verified.successor !== successor.id) throw new Error('identityMismatch');
        returned = true;
        return {record, successor};
      } finally {
        predecessor?.signer?.destroy?.();
        if(!returned) successor?.signer?.destroy?.();
      }
    }
  };
  return api;
}
