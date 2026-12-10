import {encode, decode} from './cbor.js';
import {signProfile} from './signers.js';

const utf8 = text => new TextEncoder().encode(text);
const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
const base64 = bytes => btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const json = (value, status = 200, headers = {}) => ({status, headers, body: utf8(JSON.stringify(value))});
const policy = {domain: 'id.example', labelPattern: '[a-z0-9-]+', maxClaimsPerIdentity: 3,
  maxUpdatesPerIdentityPerHour: 12, claimGraceAfterExpiry: 2_592_000,
  proofOfWork: {algorithm: 'sha256-leading-zero-bits-v1', baseBits: 4, bitsPerShorterCharacter: 0, referenceLength: 8}};
const fields = profile => decode(decode(decode(profile)[4])[0]);
const puzzle = (label, identity, bits = 4) => ({label, requiredBits: bits,
  input: [...utf8(`diem-profile-hosting-pow-v1\0id.example\0${label}\0`), ...identity]});
async function solved(work, nonce) {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...work.input, ...nonce])));
  let bits = 0;
  for(const byte of digest) { bits += Math.clz32(byte) - 24; if(byte) break; }
  return nonce.length >= 1 && nonce.length <= 64 && bits >= work.requiredBits;
}

// Independent host wire implementation; no global fetch replacement.
function fakeHost(diem) {
  const claims = new Map(), revisions = new Map(), requests = [], succeeded = new Map();
  const host = {requests, claims, succeeded, succession: false, refusal: null, limited: false, alwaysProof: false, omitBits: false, zeroBits: false};
  function problem(code, status, labels = []) {
    return json({type: 'urn:diem:profile-hosting:' + code, title: code, status, detail: 'Refused',
      labels: labels.map(label => ({label, reason: code,
        ...(code === 'proof-required' && !host.omitBits ? {requiredBits: 4} : {})}))}, status,
      status === 429 ? {'rEtRy-AfTeR': '37'} : {});
  }
  // A transfer on identity succession: the predecessor's names move to the successor at once.
  async function transfer(request, label) {
    if(host.refusal) return problem(host.refusal.code, host.refusal.status);
    let body, info;
    try {
      body = decode(request.body);
      info = await diem.verifyIdentitySuccession(body[2], {verify: diem.verify});
    } catch { return problem('invalid-succession', 422); }
    const content = fields(body[3]), id = hex(content[2]);
    if(info.successor !== id) return problem('invalid-succession', 422);
    const done = succeeded.get(info.predecessor);
    if(done) return hex(done.body) === hex(request.body) ? done.response : problem('identity-succeeded', 409);
    if(!claims.has(label) || hex(fields(claims.get(label))[2]) !== info.predecessor) return problem('invalid-succession', 422);
    const names = content[9].filter(name => name.endsWith('.id.example')).map(name => name.slice(0, -11));
    const holder = name => claims.has(name) ? hex(fields(claims.get(name))[2]) : null;
    const taken = names.filter(name => holder(name) !== null && holder(name) !== id && holder(name) !== info.predecessor);
    if(taken.length) return problem('name-taken', 409, taken);
    const proofs = Object.fromEntries((request.headers['Diem-Hosting-Proof'] || '').split(', ').filter(Boolean).map(entry => {
      const [name, nonce] = entry.split('=');
      return [name, Array.from(atob(nonce.replaceAll('-', '+').replaceAll('_', '/')), char => char.charCodeAt(0))];
    }));
    const missing = [];
    for(const name of names) {
      if(holder(name) === null && !await solved(puzzle(name, content[2]), proofs[name] || [])) missing.push(name);
    }
    if(missing.length) return problem('proof-required', 403, missing);
    for(const [name, profile] of claims) if([info.predecessor, id].includes(hex(fields(profile)[2]))) claims.delete(name);
    for(const name of names) claims.set(name, body[3]);
    revisions.set(id, body[3]);
    const response = json({identity: base64(content[2]), revision: content[5],
      domains: names.map(name => name + '.id.example')});
    succeeded.set(info.predecessor, {body: request.body, response});
    return response;
  }
  host.transport = async request => {
    requests.push(request);
    const url = new URL(request.url), label = url.hostname.slice(0, -'.id.example'.length);
    if(url.hostname === 'id.example') {
      if(url.pathname === '/.well-known/diem/hosting') return json(host.succession ? {...policy, succession: true} : policy);
      const label = url.pathname.split('/').pop();
      return json({label, status: label === 'reserved' ? 'invalid' : claims.has(label) ? 'claimed' : 'available',
        ...(!host.omitBits ? {requiredBits: host.zeroBits ? 0 : 4} : {})});
    }
    if(request.method === 'PUT' && url.pathname === '/.well-known/diem/hosting/succession') return transfer(request, label);
    if(request.method === 'GET') return claims.has(label) ? {status: 200, headers: {}, body: claims.get(label)} : json({}, 404);
    const content = fields(request.body), id = hex(content[2]), revision = BigInt(content[5]);
    if(succeeded.has(id)) return problem('identity-succeeded', 409);
    const names = content[9].filter(name => name.endsWith('.id.example')).map(name => name.slice(0, -11));
    const published = () => ({status: 200, headers: {}, body: utf8(
      `{"identity":"${base64(content[2])}","revision":${revision},"domains":${JSON.stringify(names.map(name => name + '.id.example'))}}`)});
    if(!names.includes(label) && !(names.length === 0 && claims.has(label) && hex(fields(claims.get(label))[2]) === id)) {
      return problem('host-not-listed', 422);
    }
    const previous = revisions.get(id);
    if(previous) {
      if(hex(previous) === hex(request.body)) return published();
      if(BigInt(fields(previous)[5]) >= revision) return problem('stale-revision', 409);
    }
    const taken = names.filter(name => claims.has(name) && hex(fields(claims.get(name))[2]) !== id);
    if(taken.length) return problem('name-taken', 409, taken);
    const proofs = Object.fromEntries((request.headers['Diem-Hosting-Proof'] || '').split(', ').filter(Boolean).map(entry => {
      const [name, nonce] = entry.split('=');
      return [name, Array.from(atob(nonce.replaceAll('-', '+').replaceAll('_', '/')), char => char.charCodeAt(0))];
    }));
    const missing = [];
    for(const name of names) {
      if(claims.has(name) && hex(fields(claims.get(name))[2]) === id) continue;
      if(!await solved(puzzle(name, content[2]), proofs[name] || [])) missing.push(name);
    }
    if(missing.length || host.alwaysProof) return problem('proof-required', 403, missing.length ? missing : names);
    if(host.limited) return problem('rate-limited', 429);
    for(const [name, profile] of claims) if(hex(fields(profile)[2]) === id) claims.delete(name);
    for(const name of names) claims.set(name, request.body);
    revisions.set(id, request.body);
    return published();
  };
  return host;
}

export async function exerciseHosting({diem, check, base, alice, bob}) {
  const hosting = diem.hosting, host = fakeHost(diem), transport = host.transport;
  // Each owner signs ever newer revisions of its profile with the listed domains.
  const revisions = new Map();
  const sign = (domains, owner = alice, extra = {}) => {
    const revision = (revisions.get(owner) ?? 0) + 1;
    revisions.set(owner, revision);
    return signProfile({identity: owner.identity, devices: [owner.device], domains, notBefore: base.now,
      revision, previous: revision === 1 ? new Uint8Array() : new Uint8Array(32).fill(revision), ...extra});
  };
  const first = {id: alice.identity.id, profile: await sign([base.domain])};
  const reject = async(action, expected) => {
    try { await action(); } catch(error) {
      check(typeof expected === 'function' ? expected(error) : error?.type === expected,
        `Hosting rejection: expected ${expected}, got ${error?.type || error?.message || error}`);
      return error;
    }
    throw new Error(`Expected hosting rejection ${expected}`);
  };
  const childPolicy = await hosting.policy('id.example', transport);
  check(!childPolicy.apex && childPolicy.succession === false && childPolicy.names.proofOfWork.baseBits === 4, 'Child-only hosting policy');
  const apexPolicy = await hosting.policy('id.example', async() => json({domain: 'id.example', apex: true}));
  check(apexPolicy.apex === true && apexPolicy.succession === false && !('names' in apexPolicy) && !('labelPattern' in apexPolicy), 'Apex-only policy shape');
  const bothPolicy = await hosting.policy('id.example', async() => json({...policy, apex: true}));
  check(bothPolicy.apex && bothPolicy.names.maxClaimsPerIdentity === 3, 'Combined policy');
  await reject(() => hosting.policy('id.example', async() => json({domain: 'id.example', apex: true, labelPattern: '.*'})), 'invalidResponse');
  await reject(() => hosting.policy('id.example', async() => json({domain: 'id.example'})), 'invalidResponse');
  const apexRequests = [];
  let apexBytes, refuseApex = false, apexOmitBits = false;
  const apexTransport = async request => {
    apexRequests.push(request);
    if(request.url.endsWith('/hosting')) return json({domain: 'id.example', apex: true});
    if(request.url.includes('/hosting/names/')) return json({label: request.url.split('/').pop(),
      status: request.url.endsWith('/@') && apexBytes ? 'claimed' : 'available',
      ...(!apexOmitBits ? {requiredBits: 4} : {})});
    if(request.method === 'GET') return apexBytes ? {status: 200, headers: {}, body: apexBytes} : json({}, 404);
    if(!fields(request.body)[9].includes('id.example')) return json({type: 'urn:diem:profile-hosting:host-not-listed',
      title: 'Refused', detail: 'Refused', status: 422}, 422);
    if(refuseApex) {
      const entry = (request.headers['Diem-Hosting-Proof'] || '').split(', ').find(entry => entry.startsWith('@='));
      const nonce = entry ? Array.from(atob(entry.slice(2).replaceAll('-', '+').replaceAll('_', '/')), char => char.charCodeAt(0)) : [];
      if(!await solved(puzzle('@', fields(request.body)[2]), nonce)) {
        return json({type: 'urn:diem:profile-hosting:proof-required', title: 'Refused', detail: 'Refused', status: 403,
          labels: [{label: '@', reason: 'proof-required', ...(!apexOmitBits ? {requiredBits: 4} : {})}]}, 403);
      }
    }
    apexBytes = request.body;
    const content = fields(request.body);
    return json({identity: base64(content[2]), revision: content[5], domains: content[9]});
  };
  check(await hosting.profile('id.example', {apex: true}, apexTransport) === null, 'Apex GET 404');
  const apexPlan = (await hosting.plan('id.example', ['@'], first.id, apexTransport))[0];
  check(apexPlan.label === '@' && apexPlan.status === 'needsProof' && apexPlan.requiredBits === 4 &&
    hex(apexPlan.puzzle.input) === hex(puzzle('@', fields(first.profile)[2]).input), 'Apex status and identity-bound puzzle via /names/@');
  check(apexRequests.at(-1).url.endsWith('/names/@'), 'Apex status URL');
  check((await hosting.plan('id.example', {apex: true}, first.id, apexTransport))[0].label === '@', 'Apex plan object alias');
  check((await hosting.plan('id.example', ['@', 'alice'], first.id, apexTransport)).map(name => name.label).join() === '@,alice', 'Mixed apex and child planning');
  apexOmitBits = true;
  await reject(() => hosting.plan('id.example', ['@'], first.id, apexTransport), 'unsolvable');
  apexOmitBits = false;
  const apexSigned = {profile: await sign(['id.example'])};
  const defaultApex = await hosting.publish('id.example', apexSigned.profile, {transport: apexTransport});
  check(defaultApex.domains.join() === 'id.example', 'Default apex and published domains');
  check(hex(await hosting.profile('id.example', {apex: true}, apexTransport)) === hex(apexSigned.profile), 'Apex GET bytes');
  const mixed = {profile: await sign(['id.example', 'alice.id.example'])};
  await hosting.publish('id.example', mixed.profile, {transport: apexTransport});
  check(apexRequests.at(-1).url === 'https://alice.id.example/.well-known/diem/profile.cbor', 'Default prefers child over earlier apex');
  const apexProof = await hosting.solve(apexPlan.puzzle);
  const explicitApex = await hosting.publish('id.example', mixed.profile,
    {via: {apex: true}, proofs: {'@': apexProof, alice: [1]}, transport: apexTransport});
  const apexPut = apexRequests.at(-1);
  check(apexPut.url === 'https://id.example/.well-known/diem/profile.cbor' && apexPut.headers['Diem-Hosting-Proof'] === `@=${base64(apexProof)}, alice=AQ` &&
    hex(apexPut.body) === hex(mixed.profile) && explicitApex.domains.join() === 'id.example,alice.id.example', 'Explicit apex URL, exact bytes, sorted apex and child proofs');
  refuseApex = true;
  const beforeApexRefusal = apexRequests.length, apexSolved = [];
  await hosting.publish('id.example', mixed.profile, {via: '@', transport: apexTransport, solver: work => {
    apexSolved.push(work.label); return hosting.solve(work);
  }});
  check(apexRequests.length === beforeApexRefusal + 2 && apexSolved.join() === '@' &&
    apexRequests.at(-1).headers['Diem-Hosting-Proof'].startsWith('@='), 'Apex proof-required solves and retries with @= header');
  check(hex(await hosting.profile('id.example', '@', apexTransport)) === hex(mixed.profile), 'Canonical apex profile target');
  check((await hosting.plan('id.example', ['@'], first.id, apexTransport))[0].status === 'held', 'Apex held status');
  check((await hosting.plan('id.example', ['@'], '00'.repeat(32), apexTransport))[0].status === 'taken', 'Apex taken status');
  apexOmitBits = true;
  const beforeMissingBits = apexRequests.length;
  await reject(() => hosting.publish('id.example', mixed.profile, {via: '@', transport: apexTransport,
    solver: () => { throw new Error('Missing apex bits reached solver'); }}), 'unsolvable');
  check(apexRequests.length === beforeMissingBits + 1, 'Missing apex bits never fetch policy or retry');
  apexOmitBits = false;
  const absentApex = await reject(() => hosting.publish('id.example', first.profile, {via: {apex: true}, transport: apexTransport}), 'hostingProblem');
  check(absentApex.code === 'host-not-listed', 'Host refuses an unlisted apex without a prior claim');
  for(const invalid of [null, {apex: false}, {apex: true, label: 'alice'}, 3, '@@', '@alice', 'a.b', 'BAD', '-alice', 'a'.repeat(64)]) {
    await reject(() => hosting.publish('id.example', mixed.profile, {via: invalid, transport: apexTransport}), error => error instanceof TypeError);
    await reject(() => hosting.plan('id.example', typeof invalid === 'string' ? [invalid] : invalid, first.id, apexTransport), error => error instanceof TypeError);
    await reject(() => hosting.profile('id.example', invalid, apexTransport), error => error instanceof TypeError);
    if(typeof invalid === 'string') {
      await reject(() => hosting.solve({...apexPlan.puzzle, label: invalid}), error => error instanceof TypeError);
      await reject(() => hosting.publish('id.example', mixed.profile, {proofs: {[invalid]: [1]}, transport: apexTransport}), error => error instanceof TypeError);
    }
  }
  await reject(() => hosting.policy('ID.example', apexTransport), error => error instanceof TypeError);
  const plan = await hosting.plan('id.example', ['reserved', 'alice'], first.id, transport);
  check(plan.map(name => name.status).join() === 'invalid,needsProof', 'Plan invalid and proof statuses');
  check(plan[0].requiredBits === null && plan[0].puzzle === null && plan[1].requiredBits === 4, 'Nullable plan fields');
  check(hex(plan[1].puzzle.input) === hex(puzzle('alice', fields(first.profile)[2]).input), 'Native puzzle identity binding');
  host.zeroBits = true;
  const free = (await hosting.plan('id.example', ['free'], first.id, transport))[0];
  check(free.requiredBits === 0 && free.puzzle === null, 'Zero-bit plan');
  host.zeroBits = false;
  host.omitBits = true;
  check((await hosting.plan('id.example', ['fallback'], first.id, transport))[0].requiredBits === 4, 'Policy difficulty fallback');
  host.omitBits = false;

  const golden = puzzle('alice', Array.from({length: 32}, (_, i) => i + 1), 12);
  let progress = 0;
  const nonce = await hosting.solve(golden, {onProgress: attempts => { progress = attempts; }});
  check(hex(nonce) === '0000000000002237' && progress === 8760 && await solved(golden, nonce), 'Golden nonce and independent WebCrypto verification');
  check(hex(await hosting.solve(golden, {start: 8759, stride: 3})) === hex(nonce), 'Solver start and stride');
  await reject(() => hosting.solve({...golden, requiredBits: 65}), error => error instanceof TypeError);
  await reject(() => hosting.plan('id.example', ['alice'], first.id.toUpperCase(), transport), error => error instanceof TypeError);

  const signed = {profile: await sign([base.domain, 'alice.id.example'])};
  const proof = await hosting.solve(plan[1].puzzle);
  const published = await hosting.publish('id.example', signed.profile, {proofs: {alice: proof}, transport});
  const verified = await diem.verifyProfile(signed.profile, base.now, {verify: alice.verify});
  check(published.identity === first.id && published.revision === verified.revision && published.domains.join() === 'alice.id.example', 'Create → domains → publish');
  const puts = () => host.requests.filter(request => request.method === 'PUT');
  check(hex(puts()[0].body) === hex(signed.profile) && puts()[0].headers['Diem-Hosting-Proof'] === `alice=${base64(proof)}`, 'Exact signed bytes and proof header');
  await hosting.publish('id.example', signed.profile, {transport});
  check(hex(await hosting.profile('id.example', 'alice', transport)) === hex(signed.profile), 'Child GET bytes');
  check((await hosting.plan('id.example', ['alice'], first.id, transport))[0].status === 'held', 'Held hint fetched from profile');
  check((await hosting.plan('id.example', ['alice'], '00'.repeat(32), transport))[0].status === 'taken', 'Taken hint fetched from profile');
  const other = {profile: await sign(['alice.id.example'], bob)};
  const taken = await reject(() => hosting.publish('id.example', other.profile, {transport}), 'hostingProblem');
  check(taken.code === 'name-taken' && taken.status === 409 && taken.detail === 'Refused' && taken.retryAfter === null &&
    taken.labels[0].label === 'alice' && taken.labels[0].reason === 'name-taken' && taken.labels[0].requiredBits === null, 'Problem object shape');

  const next = {profile: await sign([base.domain, 'alice.id.example', 'bob.id.example'])};
  const before = puts().length, solvedLabels = [];
  await hosting.publish('id.example', next.profile, {transport, solver: async work => {
    solvedLabels.push(work.label); return hosting.solve(work);
  }});
  check(puts().length === before + 2 && solvedLabels.join() === 'bob', 'Retry exactly the missing proof once');
  const badHost = fakeHost();
  await reject(() => hosting.publish('id.example', signed.profile, {transport: badHost.transport, solver: async() => []}), 'invalidProof');
  check(badHost.requests.filter(request => request.method === 'PUT').length === 1, 'Bad solver nonce never sent');
  await reject(() => hosting.publish('id.example', signed.profile, {transport: badHost.transport, solver: async() => [256]}), 'invalidProof');
  await reject(() => hosting.publish('id.example', signed.profile, {transport: badHost.transport, proofs: {alice: []}}), 'invalidProof');
  badHost.alwaysProof = true;
  const refusal = await reject(() => hosting.publish('id.example', signed.profile,
    {transport: badHost.transport, solver: work => hosting.solve(work)}), 'hostingProblem');
  check(refusal.code === 'proof-required' && refusal.labels[0].requiredBits === 4, 'One retry limit and difficulty error field');
  badHost.alwaysProof = false; badHost.limited = true;
  const limited = await reject(() => hosting.publish('id.example', signed.profile,
    {transport: badHost.transport, solver: work => hosting.solve(work)}), 'hostingProblem');
  check(limited.code === 'rate-limited' && limited.status === 429 && limited.retryAfter === 37 && limited.labels.length === 0, 'Retry-After seconds');

  const marker = {message: 'callback rejection'};
  await reject(() => hosting.policy('id.example', async() => { throw marker; }), error => error === marker);
  await reject(() => hosting.publish('id.example', signed.profile,
    {transport: fakeHost().transport, solver: async() => { throw marker; }}), error => error === marker);
  await reject(() => hosting.policy('id.example', async() => json({...policy, domain: 'wrong.example'})), 'domainMismatch');
  await reject(() => hosting.policy('id.example', async() => json({...policy, proofOfWork: {...policy.proofOfWork, algorithm: 'other'}})), 'unsupportedAlgorithm');
  await reject(() => hosting.policy('id.example', async() => ({status: 200, headers: {}, body: utf8('{')})), 'invalidResponse');
  await reject(() => hosting.policy('id.example', async() => ({status: 200, headers: {}, body: [256]})), 'invalidResponse');
  await reject(() => hosting.publish('id.example', [0], {transport}), 'invalidResponse');
  const status = await reject(() => hosting.policy('id.example', async() => ({status: 302, headers: {}, body: []})), 'unexpectedStatus');
  check(status.status === 302, 'Unexpected status field');
  const unknown = await reject(() => hosting.policy('id.example', async() => json({type: 'urn:diem:profile-hosting:future',
    title: 'Future', status: 503, detail: 'Later'}, 503)), 'hostingProblem');
  check(unknown.code === 'future' && unknown.labels.length === 0, 'Unknown wire code preserved');
  await reject(() => hosting.publish('id.example', first.profile, {transport}), 'noHostedName');
  await reject(() => hosting.publish('id.example', signed.profile, {via: 'outside', transport}), 'hostNotListed');
  await reject(() => hosting.publish('id.example', signed.profile, {transport: async() => json({identity: 'wrong', revision: 2, domains: []})}), 'publishedMismatch');

  const released = {profile: await sign([base.domain])};
  const release = await hosting.publish('id.example', released.profile, {via: 'alice', transport});
  check(release.domains.length === 0, 'Release through a formerly held name');
  const repeatedRelease = await reject(() => hosting.publish('id.example', released.profile, {via: 'alice', transport}), 'hostingProblem');
  check(repeatedRelease.code === 'host-not-listed', 'Completed full release requires reconciliation');

  // Unknown Diem and application fields and a >2^53 revision: publication is kind-free.
  const envelope = decode(signed.profile), message = fields(signed.profile);
  message[5] = 9007199254740993n;
  message[16] = 999;
  message['org.example.future'] = {0: 'kept'};
  const encoded = encode(message);
  envelope[4] = new Uint8Array(encode({0: new Uint8Array(encoded), 1: await alice.sign('device', encoded)}));
  const generic = encode(envelope);
  const precise = await hosting.publish('id.example', generic, {transport, solver: work => hosting.solve(work)});
  check(precise.revision === '9007199254740993', 'Kind-independent publication and exact revision');

  await reject(() => hosting.solve({...golden, requiredBits: 29}), 'unsolvable');
  await reject(() => hosting.solve({...golden, requiredBits: 64}), 'unsolvable');
  await reject(() => hosting.solve({...golden, requiredBits: 12}, {maxBits: 11}), 'unsolvable');
  await reject(() => hosting.solve(golden, {maxBits: -1}), error => error instanceof TypeError);
  await reject(() => hosting.solve(golden, {maxBits: 65}), error => error instanceof TypeError);
  const controller = new AbortController();
  setTimeout(() => controller.abort(), 0);
  await reject(() => hosting.solve({...golden, requiredBits: 64}, {signal: controller.signal, maxBits: 64}), 'cancelled');
  const solverAbort = new AbortController();
  let settled = false;
  const pending = hosting.publish('id.example', signed.profile, {transport: fakeHost().transport,
    solver: work => { setTimeout(() => solverAbort.abort(), 0); return hosting.solve({...work, requiredBits: 64}, {signal: solverAbort.signal, maxBits: 64}); }});
  await reject(() => pending.finally(() => { settled = true; }), 'cancelled');
  check(settled, 'Swift publish task settles after solver cancellation');

  const local = path => new URL('/hosting/' + path, location.href).href;
  const request = path => ({method: 'GET', url: local(path), headers: {}, body: null});
  const fetcher = hosting.fetchTransport();
  // WebKit also logs an access-control diagnostic for this handled redirect rejection.
  await reject(() => fetcher(request('redirect')), error => error instanceof TypeError);
  for(const path of ['large', 'stream']) await reject(() => fetcher(request(path)), 'tooLarge');
  for(const path of ['hang', 'body-hang']) {
    await reject(() => hosting.fetchTransport({timeout: 20})(request(path)), error => error.name === 'TimeoutError');
  }
  const fetchAbort = new AbortController();
  const cancelTransport = hosting.fetchTransport({signal: fetchAbort.signal});
  const cancelledPolicy = hosting.policy('id.example', req => cancelTransport({...req, url: local('body-hang')}));
  setTimeout(() => fetchAbort.abort(), 10);
  await reject(() => cancelledPolicy, error => error.name === 'AbortError');
  check((await hosting.policy('id.example', transport)).domain === 'id.example', 'Runtime works after aborted Swift HTTP continuation');
  const privacy = JSON.parse(new TextDecoder().decode((await fetcher(request('privacy'))).body));
  check(!privacy.cookie && !privacy.referer, 'Fetch omits credentials and referrer');
}

const fromHex = text => new Uint8Array(text.match(/../g).map(pair => parseInt(pair, 16)));

/** Transfers on identity succession against the independent host, which verifies the
 * succession with diem.verifyIdentitySuccession and implements finality and the cutoff. */
export async function exerciseTransfer({diem, check, rejects, base}) {
  const hosting = diem.hosting, host = fakeHost(diem), transport = host.transport;
  const fixture = await (await fetch('/vectors/identity-succession.json')).json();
  const vector = fixture.vectors.find(entry => entry.name === 'seed-ed25519-to-mlDSA87');
  const entropy = fromHex(vector.entropy);
  const legacy = await diem.seeds.identity(entropy, fromHex(vector.predecessorKey));
  const {record, successor} = await diem.seeds.succession(entropy, fromHex(vector.predecessorKey));
  const legacyDevice = await diem.deviceKeys.generate(), nextDevice = await diem.deviceKeys.generate();
  const sign = (identity, device, domains, revision = 1) => signProfile({identity, devices: [device], domains,
    notBefore: base.now, revision, previous: revision === 1 ? new Uint8Array() : new Uint8Array(32).fill(revision)});
  const reject = async(action, expected) => {
    try { await action(); } catch(error) {
      check(error?.type === expected, `Transfer rejection: expected ${expected}, got ${error?.type || error?.message || error}`);
      return error;
    }
    throw new Error(`Expected transfer rejection ${expected}`);
  };
  const puts = () => host.requests.filter(request => request.method === 'PUT');
  const old = await sign(legacy, legacyDevice, ['legacy.id.example']);
  const next = await sign(successor, nextDevice, ['legacy.id.example', 'extra.id.example']);

  // Hosts that do not list succession are not sent a transfer.
  check((await hosting.policy('id.example', transport)).succession === false, 'Policy without succession');
  await hosting.publish('id.example', old, {via: 'legacy', transport, solver: work => hosting.solve(work)});
  const published = puts().length;
  await reject(() => hosting.transfer('id.example', next, record, {transport}), 'successionUnsupported');
  check(puts().length === published, 'Unsupported transfer sends nothing');
  host.succession = true;
  check((await hosting.policy('id.example', transport)).succession === true, 'Policy with succession');
  const other = await sign(successor, nextDevice, ['legacy.id.example'], 2);
  await reject(() => hosting.transfer('id.example', old, record, {transport}), 'successionMismatch');
  check(puts().length === published, 'Mismatched succession sends nothing');
  for(const bad of [[], [1, 2, 3]]) await reject(() => hosting.transfer('id.example', next, bad, {transport}), 'invalidResponse');
  await rejects(() => hosting.transfer('id.example', next, 'text', {transport}));
  await rejects(() => hosting.transfer('id.example', next, record, {via: 'BAD', transport}));
  await rejects(() => hosting.transfer('id.example', next, record, {proofs: {extra: 1}, transport}));

  // Refusals reach JavaScript as hostingProblem objects with the new codes.
  for(const [code, status] of [['invalid-succession', 422], ['succession-closed', 403],
    ['identity-succeeded', 409], ['legacy-algorithm', 422]]) {
    host.refusal = {code, status};
    const error = await reject(() => hosting.transfer('id.example', next, record, {transport}), 'hostingProblem');
    check(error.code === code && error.status === status && error.detail === 'Refused', `Transfer problem ${code}`);
  }
  host.refusal = null;
  const unknown = fakeHost(diem);
  unknown.succession = true;
  const absent = await reject(() => hosting.transfer('id.example', next, record, {transport: unknown.transport}), 'hostingProblem');
  check(absent.code === 'invalid-succession' && absent.status === 422, 'Predecessor without a profile');
  const forged = record.slice();
  forged[forged.length - 1] ^= 1;
  const bad = await reject(() => hosting.transfer('id.example', next, forged, {transport}), 'hostingProblem');
  check(bad.code === 'invalid-succession', 'Host refuses an altered succession');

  // The transfer needs a proof for the successor's new name; the solver answers it once.
  const before = puts().length, solvedLabels = [];
  const missing = await reject(() => hosting.transfer('id.example', next, record, {transport}), 'hostingProblem');
  check(missing.code === 'proof-required' && missing.labels[0].label === 'extra', 'Transfer proof-required refusal');
  const receipt = await hosting.transfer('id.example', next, record, {transport, solver: async work => {
    solvedLabels.push(work.label); return hosting.solve(work);
  }});
  const sent = puts().slice(before);
  check(sent.length === 3 && solvedLabels.join() === 'extra' &&
    sent.every(request => request.url === 'https://legacy.id.example/.well-known/diem/hosting/succession') &&
    sent[2].headers['Diem-Hosting-Proof'].startsWith('extra=') && !sent[0].headers['Diem-Hosting-Proof'], 'Transfer URL, proof retry and header');
  const body = decode(sent[2].body);
  check(hex(body[2]) === hex(record) && hex(body[3]) === hex(next) && body[0] === 'Diem/hosting-succession', 'Transfer body carries the succession and profile');
  check(receipt.identity === successor.id && receipt.revision === '1' &&
    receipt.domains.join() === 'legacy.id.example,extra.id.example', 'Transfer receipt');
  check(hex(await hosting.profile('id.example', 'legacy', transport)) === hex(next) &&
    hex(await hosting.profile('id.example', 'extra', transport)) === hex(next), 'Names now serve the successor profile');

  // Repeating the identical request returns the same receipt; the predecessor is final.
  const again = await hosting.transfer('id.example', next, record, {transport});
  check(JSON.stringify(again) === JSON.stringify(receipt), 'Identical transfer repeats the receipt');
  const republished = await sign(legacy, legacyDevice, ['legacy.id.example'], 2);
  const final = await reject(() => hosting.publish('id.example', republished, {via: 'legacy', transport}), 'hostingProblem');
  check(final.code === 'identity-succeeded' && final.status === 409, 'Recorded predecessor cannot publish again');
  const second = await reject(() => hosting.transfer('id.example', other, record, {transport}), 'hostingProblem');
  check(second.code === 'identity-succeeded', 'A different transfer by a recorded predecessor is refused');
  // The apex route.
  const apexRequests = [];
  await reject(() => hosting.transfer('id.example', next, record, {via: '@', transport: async request => {
    apexRequests.push(request);
    return request.method === 'GET' ? json({...policy, apex: true, succession: true}) :
      json({type: 'urn:diem:profile-hosting:invalid-succession', title: 'Refused', status: 422, detail: 'Refused'}, 422);
  }}), 'hostingProblem');
  check(apexRequests.at(-1).url === 'https://id.example/.well-known/diem/hosting/succession', 'Apex transfer URL');
  successor.signer.destroy?.();
}
