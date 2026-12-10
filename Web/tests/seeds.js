import {decode} from './cbor.js';
import {isLowS, normalizeP256, rawIdentityKey, sign, signProfile, signers, verify} from './signers.js';

const equal = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);
const fromHex = text => new Uint8Array(text.match(/../g).map(pair => parseInt(pair, 16)));
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');

// Persistence exercises CryptoKey structured cloning and encrypted seed custody in each realm.
export async function storedCustody(seed, device, check, {engine, realm}) {
  const key = await crypto.subtle.generateKey({name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({name: 'AES-GCM', iv}, key, seed);
  const name = `seed-test-${crypto.randomUUID()}`;
  const db = await new Promise((resolve, reject) => {
    const open = indexedDB.open(name, 1);
    open.onupgradeneeded = () => open.result.createObjectStore('custody');
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
  try {
    const write = new Promise((resolve, reject) => {
      const tx = db.transaction('custody', 'readwrite');
      try { tx.objectStore('custody').put({key, iv, ciphertext, device}, 'slot'); }
      catch(error) { reject(error); }
      tx.oncomplete = resolve; tx.onerror = () => reject(tx.error);
    });
    if(engine === 'webkit' && realm === 'SharedWorker') {
      let failure;
      try { await write; } catch(error) { failure = error; }
      check(failure?.name === 'DataCloneError', 'WebKit SharedWorker CryptoKey persistence must fail with DataCloneError; update custody docs if supported');
      return device;
    }
    await write;
    const stored = await new Promise((resolve, reject) => {
      const get = db.transaction('custody').objectStore('custody').get('slot');
      get.onsuccess = () => resolve(get.result); get.onerror = () => reject(get.error);
    });
    check(stored.key.extractable === false && stored.device.privateKey.extractable === false &&
      stored.device.privateKey.algorithm.name === device.privateKey.algorithm.name &&
      stored.device.privateKey.algorithm.namedCurve === device.privateKey.algorithm.namedCurve, 'IndexedDB keeps non-extractable CryptoKeys of their algorithm');
    const opened = new Uint8Array(await crypto.subtle.decrypt({name: 'AES-GCM', iv: stored.iv}, stored.key, stored.ciphertext));
    check(equal(opened, seed), 'Encrypted seed survives IndexedDB');
    opened.fill(0);
    return stored.device;
  } finally { db.close(); indexedDB.deleteDatabase(name); }
}

export async function exerciseSeeds({diem, check, rejects, base, absent, engine, realm}) {
  const entropy = new Uint8Array(32);
  const words = diem.seeds.words(entropy);
  check(words.length === 24 && words.slice(0, 23).every(word => word === 'abandon') && words[23] === 'art', 'BIP 39 zero entropy');
  check(equal(diem.seeds.restore(` \t${words.join('\n').toUpperCase()}\r\v\f`), entropy), 'Recovery words tolerate ASCII case and whitespace');
  for(const phrase of [words.slice(1).join(' '), [...words, 'art'].join(' '), Array(24).fill('abandon').join(' '),
    words.join(','), words.join(' ').replace('art', 'árt'), words.join(' ').replace('art', 'artt')]) {
    await rejects(() => diem.seeds.restore(phrase));
  }
  for(const value of [new Uint8Array(31), new Uint8Array(33), Array(32).fill(256), new Array(32)]) {
    await rejects(() => diem.seeds.words(value));
    await rejects(() => diem.seeds.identity(value));
  }
  const generated = diem.seeds.generate();
  check(equal(diem.seeds.restore(generated.words.join(' ')), generated.entropy), 'Generated recovery words round trip');
  // New identities are ML-DSA-87; the expected key restores a legacy Ed25519 identity.
  const vectors = await (await fetch('/vectors/identity-seed.json')).json();
  const message = new Uint8Array([1, 2, 3]);
  for(const vector of vectors.vectors) {
    const derived = await diem.seeds.identity(fromHex(vector.entropy));
    check(hex(derived.publicKey) === vector.identityKey['8'], 'Native ML-DSA-87 identity-seed derivation vector');
    check(await diem.verify(rawIdentityKey(derived.publicKey), message, await sign(derived.signer, message)), 'Seed ML-DSA-87 identity signs');
    const legacy = await diem.seeds.identity(fromHex(vector.entropy), fromHex(vector.identityKey['1']));
    check(hex(legacy.publicKey) === vector.identityKey['1'] && legacy.signer.extractable === false &&
      legacy.signer.algorithm.name === 'Ed25519', 'Legacy Ed25519 identity restores from its key');
    check(await verify(rawIdentityKey(legacy.publicKey), message, await sign(legacy.signer, message)), 'Restored Ed25519 identity signs');
    derived.signer.destroy?.();
  }
  const identity = await diem.seeds.identity(entropy);
  check(decode(identity.publicKey)[2] === 1 && decode(identity.publicKey)[3] === 8, 'Identity is purpose-qualified ML-DSA-87');
  // A WebCrypto ML-DSA-87 key where the browser imports one, else a software signer.
  check(identity.signer instanceof CryptoKey ? identity.signer.extractable === false && identity.signer.algorithm.name === 'ML-DSA-87' :
    typeof identity.signer.sign === 'function' && typeof identity.signer.destroy === 'function', 'Derived signer is opaque');
  check(hex(new Uint8Array(await crypto.subtle.digest('SHA-256', identity.publicKey))) === identity.id, 'Identity ID hashes encoded key');
  check((await diem.seeds.identity(entropy, identity.publicKey)).id === identity.id, 'Identity comparison succeeds');
  await rejects(() => diem.seeds.identity(generated.entropy, identity.publicKey));
  if(identity.signer instanceof CryptoKey) for(const format of ['pkcs8', 'raw', 'jwk', 'raw-seed']) await rejects(() => crypto.subtle.exportKey(format, identity.signer));
  const device = await diem.deviceKeys.generate();
  const mlDSA = device.publicKey.length === 1952;
  check(device.privateKey.extractable === false && device.privateKey.usages.join() === 'sign' && (mlDSA ?
    device.privateKey.algorithm.name === 'ML-DSA-65' : device.privateKey.algorithm.name === 'ECDSA' &&
    device.privateKey.algorithm.namedCurve === 'P-384' && device.publicKey.length === 97 && device.publicKey[0] === 4),
    'Device is non-extractable ML-DSA-65 or P-384 with only signing authority');
  check(mlDSA === (typeof SubtleCrypto.supports === 'function' && SubtleCrypto.supports('generateKey', 'ML-DSA-65') === true), 'Device algorithm follows SubtleCrypto.supports');
  for(const format of ['pkcs8', 'raw', 'jwk']) await rejects(() => crypto.subtle.exportKey(format, device.privateKey));
  const persisted = await storedCustody(entropy, device, check, {engine, realm});
  const signature = await sign(persisted.privateKey, message);
  check(await signers(identity, persisted, diem.verify).verify(device.publicKey, message, signature), 'Custodied device key signs');
  if(!mlDSA) {
    // Raw WebCrypto signatures are high-S half the time; Diem's signers normalize them.
    const curve = {size: 48, n: fromHex('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973'),
      half: fromHex('7fffffffffffffffffffffffffffffffffffffffffffffffe3b1a6c0fa1b96efac0d06d9245853bd76760cb5666294b9')};
    for(let i = 0; i < 8; i++) {
      check(isLowS(curve, await sign(persisted.privateKey, [i])), 'P-384 device signs low-S');
    }
  }
  // A stored legacy P-256 device still signs and custodies.
  const pair = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'}, false, ['sign']);
  const legacyDevice = {privateKey: pair.privateKey, publicKey: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))};
  const storedLegacy = await storedCustody(entropy, legacyDevice, check, {engine, realm});
  const legacySignature = await sign(storedLegacy.privateKey, message);
  check(legacySignature.length === 64 && await verify(legacyDevice.publicKey, message, legacySignature), 'Stored P-256 device signs fixed-width low-S r||s');
  check(normalizeP256(legacySignature).every((byte, i) => byte === legacySignature[i]), 'P-256 signature is already low-S');
  // Recovery: the restored seed signs for the same identity with a fresh device.
  const created = await signProfile({identity, devices: [device], domains: ['seed.example'], notBefore: base.now});
  const next = await diem.deviceKeys.generate();
  const restored = await diem.seeds.identity(diem.seeds.restore(words.join(' ')), identity.publicKey);
  const recovered = await signProfile({identity: restored, devices: [next, device], domains: ['seed.example'],
    notBefore: base.now + 10, revision: 2, previous: new Uint8Array(32).fill(1)});
  const [before, after] = await Promise.all([created, recovered].map(profile => diem.verifyProfile(profile, base.now + 10, {verify: diem.verify})));
  check(before.id === after.id && after.id === identity.id && after.devices.length === 2, 'Recovery signs for the same identity');
  check(after.signer === after.devices[0].id && after.signer !== before.signer, 'Recovered profile is signed by the fresh device');
  absent(generated.entropy);
  generated.entropy.fill(0);
}
