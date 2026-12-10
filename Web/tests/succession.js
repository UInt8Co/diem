// Identity succession: Diem's native records verify in the browser, the browser's seed
// succession matches the native statement and verifies, and every altered record fails.
const fromHex = text => new Uint8Array(text.match(/../g).map(pair => parseInt(pair, 16)));
const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
const digest = async bytes => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));

export async function exerciseSuccession({diem, check, rejects}) {
  check(diem.legacyCutoff === 1_798_761_600, 'legacyCutoff is 2027-01-01T00:00:00Z');
  const crypto = {verify: diem.verify};
  const fixture = await (await fetch('/vectors/identity-succession.json')).json();
  for(const vector of fixture.vectors) {
    const info = await diem.verifyIdentitySuccession(fromHex(vector.record), crypto);
    check(hex(info.predecessorKey) === vector.predecessorKey && hex(info.successorKey) === vector.successorKey &&
      info.predecessor === await digest(fromHex(vector.predecessorKey)) &&
      info.successor === await digest(fromHex(vector.successorKey)), `Native succession ${vector.name} verifies`);
  }
  for(const vector of fixture.invalid) {
    await rejects(() => diem.verifyIdentitySuccession(fromHex(vector.record), crypto));
  }
  // The recovery-words case: the seed's Ed25519 identity moves to its ML-DSA-87 identity.
  const vector = fixture.vectors.find(entry => entry.name === 'seed-ed25519-to-mlDSA87');
  const {record, successor} = await diem.seeds.succession(fromHex(vector.entropy), fromHex(vector.predecessorKey));
  // Ed25519 signing may be randomized (Safari on macOS signs through CryptoKit), so the
  // browser's signature is verified rather than compared with the native one.
  const statement = vector.statement.length / 2, head = 5 + statement + 3;
  const predecessorSignature = record.subarray(head, head + 64);
  check(hex(record.subarray(5, 5 + statement)) === vector.statement && hex(record.subarray(0, head)) === vector.record.slice(0, 2 * head) &&
    await diem.verify(fromHex(vector.predecessorKey).subarray(-32), record.subarray(5, 5 + statement), predecessorSignature),
    'Browser succession pins the native statement and signs it with the Ed25519 identity');
  check(hex(successor.publicKey) === vector.successorKey, 'Browser successor is the seed\'s ML-DSA-87 identity');
  const info = await diem.verifyIdentitySuccession(record, crypto);
  check(info.successor === successor.id, 'Browser succession verifies');
  successor.signer.destroy?.();
  // A browser-made record kept for Swift (Tests/Vectors/web-identity-succession.json).
  const web = await (await fetch('/vectors/web-identity-succession.json')).json();
  check((await diem.verifyIdentitySuccession(fromHex(web.record), crypto)).successor === await digest(fromHex(vector.successorKey)),
    'Committed browser succession verifies');
  await rejects(() => diem.seeds.succession(fromHex(vector.entropy), successor.publicKey));
  await rejects(() => diem.seeds.succession(new Uint8Array(32), fromHex(vector.predecessorKey)));
  await rejects(() => diem.verifyIdentitySuccession(new Uint8Array(16_385), crypto));
}
