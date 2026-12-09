import {createDiem} from '../dist/diem.js';
import {encode, decode} from './cbor.js';

const check = (condition, message) => { if(!condition) throw new Error(message); };
const fromHex = text => new Uint8Array(text.match(/../g).map(pair => parseInt(pair, 16)));
const base64url = value => btoa(String.fromCharCode(...value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function rejects(action, message) {
  try { await action(); } catch { return; }
  throw new Error(`Expected rejection: ${message}`);
}
// Diem's native fixed v2 vector (Tests/DiemTests/DeviceLinkTests.swift,
// fixedCanonicalEncodingVectors): an Ed25519 device, X-Wing recipient seed 01 x 32, label
// "Interop desktop", verifies [Ed25519], 32-byte secret 00…1f.
const nativeRequest = fromHex('a60078184469656d2f6465766963652d6c696e6b2d726571756573740102025834a500684469656d2f6b6579010302020301045820ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c035904d5a500684469656d2f6b6579010302030306045904c0ec7b50cddc8360f98b189bac73d395ef947b37d8453886a253269f7b18b9eb78c1b63212471a0f979793f9936b3f496f4b5394ea69c2a35729f91c688f6bbbb864cd5e87108676c4014c2ba98204f911becae33a71e832ac012bb827578810955f8c6e2d26c0b17b7ba574990884546ba58bf6785721f3854f434cfea602e8595c71642e8d4c70934b7e54c638f5a13e1a136bc86565e6b40abc163ca65650baf953de7bb99b138ac1b695023103c9b417853c9d42e54fdb816174659d85a783e3d4613db1cbbaa63fb667a4a636804b6c4ae821ac5d6556688bab1dc10d6779b485c63c0ddacb91837c4ff3402e6214188072b4186a39c65bde524c683c95d3c8b65e37104f551b6a3602eda50b787182d703ac6a221428b4553e3b99c2b251ef642e31256c329b21d1246a71456fce700d7f50cfe5390a1c37bc133809f102c22914a1402c205c0512b733afeea04411ca5ebb0bca9392b1ee23935eb196024732daa2a1f79358e6e74b73c965a9e74778dc6921442b19328f6216a5e814ccc0639a863a437a614def5a61f38852151011b04a37bbc78c1eba4d8d1b3a1622a0dff74d25c731abb2a5fe5919f835bd3dd97330cbb7dba0b74260c963402160c4017d92256a3713c9e77ea0f4901accbd38715511784c9ec287dd85a769e081854b32aba9322a3840f6065133228c41851afcb40ea509cfbb86145fb8853ce14c649691136b8660b0077f3b2f9da82d483c1414c39a9777665899131a8336fb828480986df102628d10b54239cc20231457d4bbb7016f76029661f14ffd3532e2f8494e1613430730ab915683c3c8c4db2b4373a3057a097e23333605398b15cc4d6ac3fbd0732f21026bb0cd51fb738a740467114e7c66256b830022f28c028392cff8013d617c77a47bbda11c4a522f8f2b49f2822cc06338605671fca4518df9b3c506532c9cca3175330f8733ce11cb3fd8b95239ceebc9483cb68bff43b622911fcf4a9c57c226caa38bf0b081535999f573016b14563ec4826dc281dbabc633868a1d903d59207fc662a293735085c01f40b5b56cbb795ecabfad709d611cac73eaca579768213c18c969c59be58fcef6bdd8a85192907cd0773f81eaa24be07e0d620e9685acb0c6b0f54b47dffb510384241c4b733fe08dacb2852b2b74cc014e974a5e9db35d80d7b83ad31da1487a0170ba7fbc1c551a6f1eecb572084180b256962748d5e3200b731ac7c3928585a153b167c92a48cd91668c773707c054af16aa7bfacaa161a620600e8d08cc97601a53391da0247e5fca60cd1bb65ec0417177a9eb78cde5aa1dfae34e948417b3cc0b223803f5f40e8ae3a382848ff80c4185824076423ae4c137bd30bd81f04095c20a01e0a49f664f8f2b7f6bf6a990993cbc0596a514ccebc578c6418e825903ae11ac52831c6a48c67727409ed7274eea03eef32094271b02d4535563aa4924a2666871a4b690540c78b06043bca31ca4e42a03650ecab74792017217d10615d0acdee124e3222c90d79362207e4f7779e097501cf140b1a3431ee0cf27b23a50373d59976d82b5b1ce165f4aa1361157afad564081c85777584dd6058a1a4663b53234d7264fbac6877351d1928c6780f77d47209337271e305370df9aeffb74d7c75de55c006e2b2a979aaa76aaed9e76fa61e2a0a9aff50c054b3f819ee2da1cc9134008b9f5ec05046f496e7465726f70206465736b746f70058101');
const nativeParameter = 'pAB1RGllbS9kZXZpY2UtbGluay1jb2RlAQICWCBlCxpB6eAcsS79BXPpWL1wtHJJnni_UqdAMk47ilVNlgNYIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f';

/** Request binding, QR parsing and bounds; round trips run in link-custody.js. */
export async function run() {
  const diem = await createDiem(new URL('../dist/diem.wasm', import.meta.url));
  const inspected = await diem.deviceLink.inspect(nativeParameter, nativeRequest);
  check(inspected.label === 'Interop desktop' && inspected.verifies.join() === '1' &&
    JSON.stringify(Array.from(inspected.device)) === JSON.stringify(Array.from(decode(nativeRequest)[2])), 'Native request inspects exactly');
  for(const label of ['', 'é'.repeat(33), 'a'.repeat(65)]) {
    await rejects(() => diem.deviceLink.begin(label), 'label UTF-8 bounds');
  }
  for(const label of ['a', 'é'.repeat(32)]) {
    const started = await diem.deviceLink.begin(label);
    check((await diem.deviceLink.inspect(started.parameter, started.request)).label === label, 'Valid label boundary');
    started.session.destroy();
  }
  for(const parameter of ['', 'A', nativeParameter + '=', ' ' + nativeParameter, nativeParameter + '\n', '+' + nativeParameter, 'x'.repeat(5463)]) {
    await rejects(() => diem.deviceLink.inspect(parameter, nativeRequest), 'malformed QR text');
  }
  const code = decode(fromHex('a400754469656d2f6465766963652d6c696e6b2d636f64650102025820650b1a41e9e01cb12efd0573e958bd70b472499e78bf52a740324e3b8a554d96035820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'));
  for(const index of [0, 31]) {
    const tampered = structuredClone(code); tampered[2][index] ^= 1;
    await rejects(() => diem.deviceLink.inspect(base64url(encode(tampered)), nativeRequest), `digest byte ${index}`);
  }
  const substituted = await diem.deviceLink.begin('Relay substitution');
  await rejects(() => diem.deviceLink.inspect(nativeParameter, substituted.request), 'relay swaps the request');
  for(const [key, value] of [[0, 'Blah/device-link-request'], [1, 1], [1, 3], [4, ''], [5, []], [5, [1, 1]]]) {
    const request = decode(nativeRequest); request[key] = value;
    const encoding = new Uint8Array(encode(request));
    const matching = structuredClone(code); matching[2] = new Uint8Array(await crypto.subtle.digest('SHA-256', encoding));
    await rejects(() => diem.deviceLink.inspect(base64url(encode(matching)), encoding), 'invalid request even with matching digest');
  }
  // Diem links to X-Wing recipients only: a legacy P-256 recipient is refused on both sides.
  const p256 = await crypto.subtle.generateKey({name: 'ECDH', namedCurve: 'P-256'}, true, ['deriveBits']);
  const legacy = decode(nativeRequest);
  legacy[3] = new Uint8Array(encode({0: 'Diem/key', 1: 3, 2: 3, 3: 4, 4: new Uint8Array(await crypto.subtle.exportKey('raw', p256.publicKey))}));
  const legacyRequest = new Uint8Array(encode(legacy));
  const legacyCode = structuredClone(code); legacyCode[2] = new Uint8Array(await crypto.subtle.digest('SHA-256', legacyRequest));
  await rejects(() => diem.deviceLink.inspect(base64url(encode(legacyCode)), legacyRequest), 'P-256 recipient inspected');
  await rejects(() => diem.deviceLink.respond({code: base64url(encode(legacyCode)), request: legacyRequest, profile: [], domain: 'example.org'}),
    'P-256 recipient answered');
  const future = decode(nativeRequest); future[99] = 'future'; future['org.example.app'] = 1;
  const extended = new Uint8Array(encode(future));
  const futureCode = structuredClone(code); futureCode[2] = new Uint8Array(await crypto.subtle.digest('SHA-256', extended));
  check((await diem.deviceLink.inspect(base64url(encode(futureCode)), extended)).label === 'Interop desktop', 'Unknown request keys accepted');
  // The approving side checks the QR binding and the approval's shape before any worker runs.
  const input = {code: nativeParameter, request: substituted.request, profile: [], domain: 'example.org'};
  await rejects(() => diem.deviceLink.respond(input), 'respond checks the request digest');
  await rejects(() => diem.deviceLink.respond({...input, request: nativeRequest, seed: new Uint8Array(31)}), 'seed length');
  await rejects(() => diem.deviceLink.respond({...input, request: nativeRequest, applications: {'org.example.app': new Uint8Array(260_993)}}), 'field bounds');
  for(const response of [new Uint8Array(262_145), [256]]) {
    const begun = await diem.deviceLink.begin('Bounds');
    await rejects(() => diem.deviceLink.open(begun.session, response), 'response bounds');
    await rejects(() => diem.deviceLink.open(begun.session, []), 'failure is fatal for the session');
    begun.session.destroy();
  }
  substituted.session.destroy();
  return {realm: typeof document === 'undefined' ? 'worker' : 'window'};
}
