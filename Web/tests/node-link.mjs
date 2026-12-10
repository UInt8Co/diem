// Device-link round trips in Node, whose WebCrypto has ML-DSA-65 and ML-DSA-87 (no browser
// engine under test does yet): an ML-DSA-65 approver of an ML-DSA-87 identity links an
// ML-DSA-65 joiner, with and without seed transfer, through the isolated-WASM link realm.
// Run after the build: node tests/node-link.mjs
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {decode} from './cbor.js';
import {owner as makeOwner, signProfile} from './signers.js';

const fetchURL = globalThis.fetch;
globalThis.fetch = (url, options) => String(url).startsWith('file:') ?
  readFile(new URL(url)).then(body => new Response(body, {headers: {'Content-Type': 'application/wasm'}})) : fetchURL(url, options);
const {createDiem} = await import('../dist/diem.js');
const diem = await createDiem(new URL('../dist/diem.wasm', import.meta.url));
const owner = await makeOwner(diem);
assert.equal(owner.device.publicKey.length, 1952, 'Node generates ML-DSA-65 devices');
assert.equal(decode(owner.identity.publicKey)[3], 8, 'Seed identities are ML-DSA-87');
assert.equal(owner.identity.signer.algorithm.name, 'ML-DSA-87', 'Node imports the ML-DSA-87 seed');
const domain = 'linked.example', now = Math.floor(Date.now() / 1000) - 60;
for(const transfer of [false, true]) {
  const begun = await diem.deviceLink.begin('Node');
  try {
    const inspected = await diem.deviceLink.inspect(begun.parameter, begun.request);
    assert.equal(decode(inspected.device)[3], 5);
    assert.deepEqual(inspected.verifies, [1, 2, 5, 7, 8]);
    const profile = await signProfile({identity: owner.identity, domains: [domain], notBefore: now,
      devices: [owner.device, {publicKey: decode(inspected.device)[4]}]});
    const response = await diem.deviceLink.respond({code: begun.parameter, request: begun.request, profile, domain,
      seed: transfer ? owner.seed : undefined});
    const opened = await diem.deviceLink.open(begun.session, response);
    assert.equal(!!opened.seed, transfer);
    assert.equal(opened.device.privateKey.algorithm.name, 'ML-DSA-65');
    assert.equal(opened.device.privateKey.extractable, false);
    if(transfer) assert.equal((await diem.seeds.identity(opened.seed, owner.identity.publicKey)).id, owner.identity.id);
    opened.seed?.fill(0);
  } finally { begun.session.destroy(); }
}
console.log('PASS node device link: ML-DSA-65 approver of an ML-DSA-87 identity and ML-DSA-65 joiner, with and without seed transfer');
