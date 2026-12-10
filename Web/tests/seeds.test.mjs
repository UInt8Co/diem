import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';
import {identityContext, mlDSA65IdentityContext, mlDSA87IdentityContext, seeds} from '../seeds.js';
import {rawIdentityKey, sign, verify} from '../crypto-support.js';
import {sha256} from '@noble/hashes/sha2.js';

const api = seeds();
const hex = value => Buffer.from(value).toString('hex');
const vectors = JSON.parse(await readFile(new URL('../../Tests/Vectors/identity-seed.json', import.meta.url)));

test('JS codec, context and identity match the committed Diem vectors for ML-DSA-87, ML-DSA-65 and Ed25519', async() => {
  for(const vector of vectors.vectors) {
    const entropy = Buffer.from(vector.entropy, 'hex');
    try {
      assert.equal(hex(identityContext), vector.context['1']);
      assert.equal(hex(mlDSA65IdentityContext), vector.context['5']);
      assert.equal(hex(mlDSA87IdentityContext), vector.context['8']);
      assert.equal(api.words(entropy).join(' '), vector.phrase);
      const restored = api.restore(` \t${vector.phrase.toUpperCase().replaceAll(' ', '\n')}\r\v\f`);
      try { assert.equal(hex(restored), vector.entropy); } finally { restored.fill(0); }
      const message = new Uint8Array([1, 2, 3]);
      // New identities are ML-DSA-87; Node imports the seed as a WebCrypto key.
      const identity = await api.identity(entropy);
      assert.equal(hex(identity.publicKey), vector.identityKey['8']);
      assert.equal(identity.signer.extractable, false);
      assert.equal(identity.signer.algorithm.name, 'ML-DSA-87');
      const signature = await sign(identity.signer, message);
      assert.equal(signature.length, 4627);
      assert.equal(await verify(rawIdentityKey(identity.publicKey), message, signature), true);
      // An ML-DSA-65 identity, of which none was issued, still restores from its expected key.
      const mlDSA65 = await api.identity(entropy, Buffer.from(vector.identityKey['5'], 'hex'));
      assert.equal(hex(mlDSA65.publicKey), vector.identityKey['5']);
      assert.equal(mlDSA65.signer.algorithm.name, 'ML-DSA-65');
      assert.equal(await verify(rawIdentityKey(mlDSA65.publicKey), message, await sign(mlDSA65.signer, message)), true);
      // A legacy Ed25519 identity restores from its expected key.
      const legacyKey = Buffer.from(vector.identityKey['1'], 'hex');
      const legacy = await api.identity(entropy, legacyKey);
      assert.equal(hex(legacy.publicKey), vector.identityKey['1']);
      assert.equal(legacy.signer.extractable, false);
      assert.equal(await verify(rawIdentityKey(legacy.publicKey), message, await sign(legacy.signer, message)), true);
      assert.equal((await api.identity(entropy, identity.publicKey)).id, identity.id);
    } finally { entropy.fill(0); }
  }
  for(const phrase of vectors.invalid) assert.throws(() => api.restore(phrase));
  const phrase = vectors.vectors[0].phrase;
  const padded = api.restore(' '.repeat(1025) + phrase);
  try { assert.equal(hex(padded), vectors.vectors[0].entropy); } finally { padded.fill(0); }
  assert.throws(() => api.restore(phrase.replace(' ', '\u00a0')));
  for(const entropy of [new Uint8Array(31), Array(32).fill(-1), new Array(32)]) {
    assert.throws(() => api.words(entropy));
    await assert.rejects(() => api.identity(entropy));
  }
});

test('without WebCrypto ML-DSA the identity signer is software that wipes its seed', async() => {
  const supports = SubtleCrypto.supports;
  const entropy = Buffer.from(vectors.vectors[3].entropy, 'hex');
  SubtleCrypto.supports = () => false;
  try {
    for(const [code, expected, length] of [['8', undefined, 4627], ['5', vectors.vectors[3].identityKey['5'], 3309]]) {
      const identity = await api.identity(entropy, expected && Buffer.from(expected, 'hex'));
      assert.equal(hex(identity.publicKey), vectors.vectors[3].identityKey[code]);
      assert.ok(!(identity.signer instanceof CryptoKey));
      assert.equal(identity.signer.algorithm.name, `ML-DSA-${code === '8' ? 87 : 65}`);
      const message = new Uint8Array([4, 5, 6]);
      const signature = await sign(identity.signer, message);
      assert.equal(signature.length, length);
      assert.equal(await verify(rawIdentityKey(identity.publicKey), message, signature), true);
      identity.signer.destroy();
      await assert.rejects(() => sign(identity.signer, message));
    }
  } finally { SubtleCrypto.supports = supports; entropy.fill(0); }
});

test('a committed web ML-DSA-87 signature verifies and binds its message', async() => {
  const fixture = JSON.parse(await readFile(new URL('../../Tests/Vectors/web-ml-dsa-87.json', import.meta.url)));
  const identity = await api.identity(Buffer.from(fixture.entropy, 'hex'));
  const key = rawIdentityKey(identity.publicKey), message = Buffer.from(fixture.message, 'hex');
  const signature = Buffer.from(fixture.signature, 'hex');
  assert.equal(key.length, 2592);
  assert.equal(await verify(key, message, signature), true);
  signature[0] ^= 1;
  assert.equal(await verify(key, message, signature), false);
  assert.equal(await verify(key, message, signature.subarray(0, 3309)), false);
});

test('identity temporaries are cleared after success, mismatch and WebCrypto failures', async() => {
  const subtle = crypto.subtle;
  const original = Object.fromEntries(['importKey', 'deriveBits'].map(name => [name, subtle[name]]));
  const entropy = Buffer.from(vectors.vectors[3].entropy, 'hex');
  const legacy = Buffer.from(vectors.vectors[3].identityKey['1'], 'hex');
  try {
    for(const failure of [undefined, 'mismatch', 'HKDF', 'deriveBits', 'ML-DSA-87', 'Ed25519']) {
      const buffers = [];
      subtle.importKey = async function(format, input, algorithm, extractable, usages) {
        buffers.push(input);
        assert.equal(extractable, false);
        if(algorithm === failure) throw new Error('injected');
        return original.importKey.call(this, format, input, algorithm, extractable, usages);
      };
      subtle.deriveBits = async function(algorithm, key, length) {
        assert.equal(key.extractable, false);
        assert.deepEqual(key.usages, ['deriveBits']);
        if(failure === 'deriveBits') throw new Error('injected');
        const result = await original.deriveBits.call(this, algorithm, key, length);
        buffers.push(new Uint8Array(result));
        return result;
      };
      // An Ed25519 failure needs a legacy key; the injected ML-DSA-87 import falls back to software.
      const expected = failure === 'mismatch' ? Buffer.from(vectors.vectors[0].identityKey['8'], 'hex') : failure === 'Ed25519' ? legacy : undefined;
      if(failure && failure !== 'ML-DSA-87') await assert.rejects(() => api.identity(entropy, expected));
      else await api.identity(entropy, expected);
      assert.ok(buffers.length > 0);
      for(const buffer of buffers) assert.ok(buffer.every(byte => byte === 0), `${failure}: retained secret`);
      assert.equal(hex(entropy), vectors.vectors[3].entropy, 'caller retains ownership');
    }
  } finally { Object.assign(subtle, original); entropy.fill(0); }
});

test('generation clears unreturned entropy when randomness fails', () => {
  const random = crypto.getRandomValues;
  let input;
  crypto.getRandomValues = bytes => { input = bytes; bytes.fill(123); throw new Error('injected'); };
  try {
    assert.throws(() => api.generate());
    assert.ok(input.every(byte => byte === 0));
  } finally { crypto.getRandomValues = random; }
});

const successions = JSON.parse(await readFile(new URL('../../Tests/Vectors/identity-succession.json', import.meta.url)));

test('a seed succession matches the committed statement and legacy signature and returns only after Diem verifies it', async() => {
  const vector = successions.vectors.find(entry => entry.name === 'seed-ed25519-to-mlDSA87');
  const entropy = Buffer.from(vector.entropy, 'hex'), predecessorKey = Buffer.from(vector.predecessorKey, 'hex');
  let verified;
  // Stands in for the WASM export: splits the record and checks both signatures in JavaScript.
  const exports = {async verifyIdentitySuccession(record, crypto) {
    verified = record;
    const bytes = Uint8Array.from(record), statement = bytes.subarray(5, 5 + vector.statement.length / 2);
    const first = bytes.subarray(5 + statement.length + 3, 5 + statement.length + 3 + 64);
    const second = bytes.subarray(5 + statement.length + 3 + 64 + 4);
    assert.equal(await crypto.verify(rawIdentityKey(predecessorKey), statement, first), true);
    assert.equal(await crypto.verify(rawIdentityKey(Buffer.from(vector.successorKey, 'hex')), statement, second), true);
    return {predecessor: hex(sha256(predecessorKey)), successor: hex(sha256(Buffer.from(vector.successorKey, 'hex')))};
  }};
  try {
    const {record, successor} = await seeds(exports).succession(entropy, predecessorKey);
    assert.equal(hex(successor.publicKey), vector.successorKey);
    assert.deepEqual(Array.from(record), verified);
    // The statement and Ed25519 signature are deterministic; ML-DSA-87 signing is hedged.
    const signed = 5 + vector.statement.length / 2 + 3 + 64;
    assert.equal(hex(record.subarray(5, 5 + vector.statement.length / 2)), vector.statement);
    assert.equal(hex(record.subarray(0, signed)), vector.record.slice(0, 2 * signed));
    assert.equal(record.length, vector.record.length / 2);
    successor.signer.destroy?.();
    // The seed's own ML-DSA-87 identity, another seed's key and a failed verification all reject.
    await assert.rejects(() => seeds(exports).succession(entropy, successor.publicKey), /identityMismatch/);
    await assert.rejects(() => seeds(exports).succession(Buffer.alloc(32, 9), predecessorKey), /identityMismatch/);
    await assert.rejects(() => seeds({verifyIdentitySuccession: async() => { throw new Error('invalidSignature'); }})
      .succession(entropy, predecessorKey), /invalidSignature/);
  } finally { entropy.fill(0); }
});

test('legacyCutoff is Diem\'s LegacyCutoff.time', async() => {
  const {legacyCutoff} = await import('../client.js');
  const source = await readFile(new URL('../../Sources/Diem/Keys.swift', import.meta.url), 'utf8');
  assert.equal(legacyCutoff, Number(source.match(/static let time[^=]*= ([0-9_]+)/)[1].replaceAll('_', '')));
});
