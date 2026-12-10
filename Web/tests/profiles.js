import {encode, decode} from './cbor.js';
import {signProfile, utf8} from './signers.js';

const fromHex = text => new Uint8Array(text.match(/../g).map(pair => parseInt(pair, 16)));
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

export async function exerciseProfiles({diem, check, rejects, alice, base}) {
  const verifier = {verify: alice.verify};
  const rejectsWith = async(action, message) => {
    try { await action(); } catch(error) {
      check(String(error).includes(message), `Expected ${message}, got ${error}`);
      return;
    }
    throw new Error(`Expected ${message} rejection`);
  };
  // Diem's committed cross-language vectors (ML-DSA-65, Ed25519 and P-256), with one application field.
  const fixture = await (await fetch('/vectors/diem-v5.json')).json();
  for(const vector of fixture.vectors) {
    const info = await diem.verifyProfile(fromHex(vector.profile), fixture.now, verifier);
    check(info.id === vector.identityID && info.signer === vector.deviceID && info.generation === '1' &&
      info.revision === '1' && info.notBefore === String(fixture.now) && !info.lapsed, `Vector ${vector.algorithm} facts`);
    check(info.domains.join() === 'vectors.example' && info.devices.length === 1 &&
      equal(info.devices[0].key, fromHex(vector.deviceKey)), `Vector ${vector.algorithm} domains and devices`);
    check(Object.keys(info.applications).join() === fixture.application &&
      equal(info.applications[fixture.application], encode(utf8('cross-language profile'))), `Vector ${vector.algorithm} raw application value`);
    if(vector.highS) {
      // Signed high-S, as before Diem enforced low-S: the stored profile verifies as stored,
      // even through a verifier that refuses high-S.
      const stored = await diem.verifyProfile(fromHex(vector.highS.profile), fixture.now, verifier);
      check(stored.id === info.id && stored.signer === info.signer && stored.revision === info.revision,
        `Vector ${vector.algorithm} high-S stored profile`);
    }
  }
  check(fixture.vectors.some(vector => vector.highS), 'High-S stored profile vector');
  check(fixture.vectors.some(vector => vector.algorithm === 5), 'ML-DSA-65 profile vector');
  // ML-DSA-65 verification refuses a corrupted vector signature.
  const mlDSA = fixture.vectors.find(vector => vector.algorithm === 5);
  const tampered = fromHex(mlDSA.contentSignature); tampered[0] ^= 1;
  check(await diem.verify(fromHex(mlDSA.deviceKey).slice(-1952), fromHex(mlDSA.contentMessage), fromHex(mlDSA.contentSignature)) &&
    !await diem.verify(fromHex(mlDSA.deviceKey).slice(-1952), fromHex(mlDSA.contentMessage), tampered), 'ML-DSA-65 vector signature verifies exactly');

  // A P-384 device under an ML-DSA-87 identity, signing low-S in every browser.
  const pair = await crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-384'}, false, ['sign']);
  const p384 = {privateKey: pair.privateKey, publicKey: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))};
  const p384Profile = await signProfile({identity: alice.identity, devices: [p384], domains: ['p384.example'], notBefore: base.now});
  const p384Info = await diem.verifyProfile(p384Profile, base.now, verifier);
  check(p384Info.id === alice.identity.id && decode(p384Info.devices[0].key)[3] === 7, 'P-384 device profile verifies');
  const highS = decode(p384Profile), signed = decode(highS[4]);
  const s = signed[1].slice(48), n = fromHex('ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973');
  let borrow = 0;
  for(let i = 47; i >= 0; i--) { const d = n[i] - s[i] - borrow; signed[1][48 + i] = d & 0xff; borrow = d < 0 ? 1 : 0; }
  highS[4] = new Uint8Array(encode(signed));
  await rejectsWith(() => diem.verifyProfile(encode(highS), base.now, verifier), 'invalidSignature');

  // Independently signed profiles: several applications, a P-256 signer and lapse boundaries.
  const second = await diem.deviceKeys.generate();
  const applications = {'org.example.notes': {0: 'notes', 1: [1, 2]}, 'com.example': utf8('opaque')};
  const profile = await signProfile({identity: alice.identity, devices: [alice.device, second],
    domains: ['alice.example.org', 'alias.example.org'], applications, notBefore: base.now, revision: 3,
    generation: 2, previous: new Uint8Array(32).fill(9)});
  const info = await diem.verifyProfile(profile, base.now, verifier);
  check(info.id === alice.identity.id && info.generation === '2' && info.revision === '3' &&
    info.expiresAt === String(base.now + 86_400) && info.domains.join() === 'alice.example.org,alias.example.org', 'Profile facts');
  check(info.devices.length === 2 && info.devices[1].expiresAt === String(base.now + 30 * 86_400) &&
    info.signer === info.devices[0].id, 'Device list and signer');
  check(Object.keys(info.applications).join() === 'com.example,org.example.notes' &&
    equal(info.applications['org.example.notes'], encode(applications['org.example.notes'])), 'Application IDs and raw values');
  for(const [now, lapsed] of [[base.now - 1, true], [base.now, false], [base.now + 86_399, false], [base.now + 86_400, true],
    [base.now + 400 * 86_400, true]]) {
    check((await diem.verifyProfile(profile, now, verifier)).lapsed === lapsed, `Validity boundary ${now}`);
  }

  // Tampering, signature and structure failures.
  const corrupt = profile.slice(); corrupt[corrupt.length - 1] ^= 1;
  await rejectsWith(() => diem.verifyProfile(corrupt, base.now, verifier), 'invalidSignature');
  await rejectsWith(() => diem.verifyProfile(profile, base.now, {verify: async() => false}), 'invalidSignature');
  await rejects(() => diem.verifyProfile(profile, base.now, {verify: async() => { throw new Error('Verifier refused'); }}));
  const unsigned = decode(profile); unsigned[1] = 4;
  await rejectsWith(() => diem.verifyProfile(encode(unsigned), base.now, verifier), 'invalidEncoding');
  const invalidID = await signProfile({identity: alice.identity, devices: [alice.device], notBefore: base.now,
    applications: {'Not.An.ID': 1}});
  await rejectsWith(() => diem.verifyProfile(invalidID, base.now, verifier), 'invalidEncoding');
  for(const [encoding, now, candidate] of [[profile, -1, verifier], [profile, 1.5, verifier], [profile, base.now, {}], [[256], base.now, verifier]]) {
    await rejects(() => diem.verifyProfile(encoding, now, candidate));
  }
  check((await diem.verifyProfile(profile, base.now, verifier)).id === info.id, 'Runtime survives rejections');
  return {profile, second};
}
