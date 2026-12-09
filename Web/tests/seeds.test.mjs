import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {test} from 'node:test';
import {identityContext, mlDSAIdentityContext, seeds} from '../seeds.js';
import {rawIdentityKey, sign, verify} from '../crypto-support.js';

const api = seeds();
const hex = value => Buffer.from(value).toString('hex');
const vectors = JSON.parse(await readFile(new URL('../../Tests/Vectors/identity-seed.json', import.meta.url)));

test('JS codec, context and identity match the committed Diem vectors for ML-DSA-65 and Ed25519', async() => {
  for(const vector of vectors.vectors) {
    const entropy = Buffer.from(vector.entropy, 'hex');
    try {
      assert.equal(hex(identityContext), vector.context['1']);
      assert.equal(hex(mlDSAIdentityContext), vector.context['5']);
      assert.equal(api.words(entropy).join(' '), vector.phrase);
      const restored = api.restore(` \t${vector.phrase.toUpperCase().replaceAll(' ', '\n')}\r\v\f`);
      try { assert.equal(hex(restored), vector.entropy); } finally { restored.fill(0); }
      const message = new Uint8Array([1, 2, 3]);
      // New identities are ML-DSA-65; Node imports the seed as a WebCrypto key.
      const identity = await api.identity(entropy);
      assert.equal(hex(identity.publicKey), vector.identityKey['5']);
      assert.equal(identity.signer.extractable, false);
      assert.equal(identity.signer.algorithm.name, 'ML-DSA-65');
      assert.equal(await verify(rawIdentityKey(identity.publicKey), message, await sign(identity.signer, message)), true);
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

test('without WebCrypto ML-DSA-65 the identity signer is software that wipes its seed', async() => {
  const supports = SubtleCrypto.supports;
  const entropy = Buffer.from(vectors.vectors[3].entropy, 'hex');
  SubtleCrypto.supports = () => false;
  try {
    const identity = await api.identity(entropy);
    assert.equal(hex(identity.publicKey), vectors.vectors[3].identityKey['5']);
    assert.ok(!(identity.signer instanceof CryptoKey));
    const message = new Uint8Array([4, 5, 6]);
    const signature = await sign(identity.signer, message);
    assert.equal(signature.length, 3309);
    assert.equal(await verify(rawIdentityKey(identity.publicKey), message, signature), true);
    identity.signer.destroy();
    await assert.rejects(() => sign(identity.signer, message));
  } finally { SubtleCrypto.supports = supports; entropy.fill(0); }
});

test('identity temporaries are cleared after success, mismatch and WebCrypto failures', async() => {
  const subtle = crypto.subtle;
  const original = Object.fromEntries(['importKey', 'deriveBits'].map(name => [name, subtle[name]]));
  const entropy = Buffer.from(vectors.vectors[3].entropy, 'hex');
  const legacy = Buffer.from(vectors.vectors[3].identityKey['1'], 'hex');
  try {
    for(const failure of [undefined, 'mismatch', 'HKDF', 'deriveBits', 'ML-DSA-65', 'Ed25519']) {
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
      // An Ed25519 failure needs a legacy key; the injected ML-DSA-65 import falls back to software.
      const expected = failure === 'mismatch' ? Buffer.from(vectors.vectors[0].identityKey['5'], 'hex') : failure === 'Ed25519' ? legacy : undefined;
      if(failure && failure !== 'ML-DSA-65') await assert.rejects(() => api.identity(entropy, expected));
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
