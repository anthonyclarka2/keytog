import assert from 'node:assert/strict';
import { P256Keypair } from 'npm:@atproto/crypto@0.5.8';
import { readCar, verifyRepo } from 'npm:@atproto/repo@0.11.8';
import { CID } from 'npm:multiformats@13.4.2/cid';
import { sha256 } from 'npm:multiformats@13.4.2/hashes/sha2';
import * as raw from 'npm:multiformats@13.4.2/codecs/raw';
import { authorize, rejectUnresolvableScope } from './oauth.mjs';

const pds = 'https://cocoon.keytog.test';
const plc = 'https://plc.keytog.test';
const collection = 'dev.keytog.test';
const handle = 'public.cocoon.keytog.test';
const password = crypto.randomUUID() + crypto.randomUUID();

async function request(origin, path, { params, json, body, token, type } = {}) {
  const url = new URL(path, origin);
  url.search = new URLSearchParams(params);
  const headers = new Headers();
  if (token) headers.set('authorization', `Bearer ${token}`);
  if (json) headers.set('content-type', 'application/json');
  if (type) headers.set('content-type', type);
  return fetch(url, {
    method: json || body ? 'POST' : 'GET',
    headers,
    body: json ? JSON.stringify(json) : body,
    redirect: 'error',
    signal: AbortSignal.timeout(15_000),
  });
}

function xrpc(endpoint, options) {
  return request(pds, `/xrpc/${endpoint}`, options);
}

async function ok(responsePromise, label) {
  const response = await responsePromise;
  assert.equal(response.status, 200, label);
  return response;
}

async function json(endpoint, options) {
  return (await ok(xrpc(endpoint, options), endpoint)).json();
}

async function rejects(responsePromise, status, error) {
  const response = await responsePromise;
  assert.equal(response.status, status, error);
  if (error) assert.equal((await response.json()).error, error);
}

const { did } = await json('com.atproto.server.createAccount', {
  json: { handle, email: 'public@example.invalid', password },
});
assert.match(did, /^did:plc:[a-z2-7]{24}$/);
const { did: sessionDid, accessJwt: token } = await json(
  'com.atproto.server.createSession',
  { json: { identifier: handle, password } },
);
assert.equal(sessionDid, did);
assert.ok(typeof token === 'string' && token.length > 0);
const doc = await (await ok(request(plc, `/${did}`), 'PLC DID document')).json();
assert.equal(doc.id, did);
assert.ok(doc.alsoKnownAs.includes(`at://${handle}`));
assert.equal(doc.service.find(({ id }) => id === '#atproto_pds' || id === `${did}#atproto_pds`)?.serviceEndpoint, pds);
const signingKey = doc.verificationMethod.find(({ id }) => id === `${did}#atproto`)?.publicKeyMultibase;
assert.match(signingKey, /^z/);
assert.ok(doc.verificationMethod.some(({ id }) => id === `${did}#atproto_kem`));
const response = await ok(request(`https://${handle}`, '/.well-known/atproto-did'), 'PDS handle resolution');
assert.equal((await response.text()).trim(), did);
console.log('PASS local PLC, HTTPS handle resolution, password session and published KEM key');
const resolve = await xrpc('com.atproto.identity.resolveHandle', { params: { handle } });
if (resolve.ok) assert.equal((await resolve.json()).did, did);
console.log(`OBSERVED resolveHandle XRPC HTTP ${resolve.status}`);

const record = { repo: did, collection, rkey: 'crud' };
const initial = { $type: collection, text: 'before' };
const updated = { $type: collection, text: 'after' };
const create = await json('com.atproto.repo.createRecord', {
  token, json: { ...record, record: initial, validate: false },
});
assert.equal(create.uri, `at://${did}/${collection}/crud`);
const get = () => json('com.atproto.repo.getRecord', { params: record });
assert.deepEqual((await get()).value, initial);
const list = () => json('com.atproto.repo.listRecords', { params: { repo: did, collection } });
assert.deepEqual((await list()).records.map(({ uri }) => uri), [create.uri]);

const put = (swapRecord, swapCommit) => xrpc('com.atproto.repo.putRecord', {
  token, json: { ...record, swapRecord, swapCommit, record: updated, validate: false },
});
const latest = () => json('com.atproto.sync.getLatestCommit', { params: { did } });
const { cid: before } = await latest();
const { cid: after } = await (await ok(put(create.cid, before), 'valid record and commit CAS')).json();
const { cid: commit } = await latest();
assert.notEqual(after, create.cid);
assert.notEqual(commit, before);
await rejects(put(create.cid, commit), 400, 'InvalidSwap');
await rejects(put(after, before), 400, 'InvalidSwap');
assert.deepEqual((await get()).value, updated);
assert.equal((await latest()).cid, commit);
console.log('PASS public create, get, list, put, and record/commit CAS with stale-write rejection');

const car = await ok(xrpc('com.atproto.sync.getRepo', { params: { did } }), 'CAR export');
assert.equal(car.headers.get('content-type'), 'application/vnd.ipld.car');
const { roots, blocks } = await readCar(new Uint8Array(await car.arrayBuffer()));
assert.deepEqual(roots.map(String), [commit]);
const verified = await verifyRepo(blocks, roots[0], did, `did:key:${signingKey}`);
assert.equal(verified.creates.length, 1);
assert.equal(verified.creates[0].cid.toString(), after);
console.log('PASS CAR root, commit signature and MST record inclusion verified with @atproto/repo');

async function deleteRecord(target, cid) {
  await json('com.atproto.repo.deleteRecord', { token, json: { ...target, swapRecord: cid } });
  const missing = await xrpc('com.atproto.repo.getRecord', { params: target });
  assert.ok([400, 404].includes(missing.status), 'deleted record status');
  assert.equal((await missing.json()).error, 'RecordNotFound');
}
await deleteRecord(record, after);
assert.equal((await list()).records.length, 0);
console.log('PASS public delete and CAS-protected removal');

const bytes = crypto.getRandomValues(new Uint8Array(128));
const { blob } = await json('com.atproto.repo.uploadBlob', {
  token, body: bytes, type: 'application/octet-stream',
});
const cid = CID.createV1(raw.code, await sha256.digest(bytes)).toString();
assert.equal(blob.ref.$link, cid);
assert.equal(blob.size, bytes.length);
assert.equal(blob.mimeType, 'application/octet-stream');
const getBlob = () => xrpc('com.atproto.sync.getBlob', { params: { did, cid } });
const listBlobs = () => json('com.atproto.sync.listBlobs', { params: { did } });
async function checkBlob(label) {
  const response = await ok(getBlob(), label);
  assert.deepEqual(new Uint8Array(await response.arrayBuffer()), bytes, label);
}
await checkBlob('anonymous staged blob read');
assert.ok((await listBlobs()).cids.includes(cid));
console.log('PASS staged blob GET HTTP 200 and public list verified');

const blobRecord = { ...record, rkey: 'blob' };
const { cid: blobRecordCid } = await json('com.atproto.repo.createRecord', {
  token, json: { ...blobRecord, record: { $type: collection, blob }, validate: false },
});
await checkBlob('anonymous associated blob read');
assert.ok((await listBlobs()).cids.includes(cid));
console.log('PASS associated blob GET HTTP 200, bytes and public list verified');

await deleteRecord(blobRecord, blobRecordCid);
await rejects(getBlob(), 400, 'BlobNotFound');
assert.ok(!(await listBlobs()).cids.includes(cid));
console.log('PASS last public reference deleted, blob missing and unlisted');

const appPassword = await xrpc('com.atproto.server.createAppPassword', {
  token, json: { name: 'synthetic probe' },
});
assert.equal(appPassword.ok, false, 'Cocoon does not issue app passwords');
console.log(`OBSERVED app-password creation HTTP ${appPassword.status}`);

await rejects(xrpc('com.atproto.space.listSpaces'), 401);
const spaceType = 'dev.keytog.castleSpace';
const { space } = await json('com.atproto.space.createSpace', {
  token,
  json: {
    spaceType,
    skey: 'test',
    policy: {
      $type: 'com.atproto.memberspace.policy',
      publicRead: false,
      publicWrite: false,
      publishPolicy: false,
      publishMembers: false,
    },
  },
});
assert.equal(space, `at://${did}/space/${spaceType}/test`);
const privateRecord = { ...record, space, rkey: 'private' };
const value = { $type: collection, text: 'private fixture' };
const strict = await xrpc('com.atproto.space.createRecord', {
  token, json: { ...privateRecord, record: value, validate: true },
});
assert.equal(strict.status, 400);
assert.equal((await strict.json()).error, 'InvalidRecord');
const permissive = await json('com.atproto.space.createRecord', {
  token, json: { ...privateRecord, record: value, validate: false },
});
assert.equal(typeof permissive.cid, 'string');
const privateRead = { ...privateRecord, repo: did };
assert.deepEqual((await json('com.atproto.space.getRecord', {
  token, params: privateRead,
})).value, value);
await rejects(xrpc('com.atproto.space.getRecord', { params: privateRead }), 401);
console.log('PASS owner Space record with validation disabled, strict validation fails, anonymous read denied');

const { blob: privateBlob } = await json('com.atproto.repo.uploadBlob', {
  token,
  body: crypto.getRandomValues(new Uint8Array(128)),
  type: 'application/octet-stream',
});
const privateCid = privateBlob.ref.$link;
const publicPrivateBlob = () => xrpc('com.atproto.sync.getBlob', {
  params: { did, cid: privateCid },
});
assert.equal((await publicPrivateBlob()).status, 200);
const attachment = { ...privateRecord, rkey: 'attachment' };
await json('com.atproto.space.createRecord', {
  token,
  json: { ...attachment, record: { $type: collection, blob: privateBlob }, validate: false },
});
await rejects(publicPrivateBlob(), 400, 'BlobNotFound');
assert.ok(!(await listBlobs()).cids.includes(privateCid));
const spaceBlob = await ok(xrpc('com.atproto.space.getBlob', {
  token, params: { space, repo: did, cid: privateCid },
}), 'owner Space blob');
assert.equal((await spaceBlob.arrayBuffer()).byteLength, privateBlob.size);
await json('com.atproto.space.deleteRecord', { token, json: attachment });
await rejects(publicPrivateBlob(), 400, 'BlobNotFound');
console.log('PASS Space-only blob is public at staging, hidden after association and after deletion');

const starParams = { space, repo: did };
await rejects(xrpc('com.atproto.space.getRepo', { params: starParams }), 401);
const star = await ok(xrpc('com.atproto.space.getRepo', {
  token, params: starParams,
}), 'password-session owner STAR export');
assert.equal(star.headers.get('content-type'), 'application/vnd.dasl.star');
const starBytes = new Uint8Array(await star.arrayBuffer());
assert.deepEqual(starBytes.subarray(0, 4), Uint8Array.of(0x2a, 0x6c, 0x01, 0x00));
console.log('PASS owner STAR export media type and stream signature, anonymous export denied');

await rejectUnresolvableScope(pds, handle, `atproto space:${spaceType}?authority=*&action=read`);
console.log('PASS Cocoon rejects a concrete Space OAuth scope when its declaration is unavailable');

async function createActor(role) {
  const actorHandle = `${role}.cocoon.keytog.test`;
  const actorPassword = crypto.randomUUID() + crypto.randomUUID();
  const result = await json('com.atproto.server.createAccount', {
    json: { handle: actorHandle, password: actorPassword, email: `${role}@example.invalid` },
  });
  return { did: result.did, handle: actorHandle, password: actorPassword };
}

const scope = `atproto space:*?authority=${did}&skey=*&action=read`;
const ownerOAuth = await authorize(pds, { did, handle, password }, scope);
const member = await createActor('member');
const outsider = await createActor('outsider');
await json('com.atproto.memberspace.putMembers', {
  token,
  json: { space, members: [{ did: member.did, read: true, write: false }] },
});
const memberOAuth = await authorize(pds, member, scope);
const outsiderOAuth = await authorize(pds, outsider, scope);

async function issueCredential(oauth) {
  const url = new URL('/xrpc/com.atproto.space.getDelegationToken', pds);
  url.search = new URLSearchParams({ space });
  const delegation = await ok(oauth(url), 'OAuth Space delegation token');
  const { token: delegationToken } = await delegation.json();
  assert.ok(typeof delegationToken === 'string');
  const credentialKey = (await P256Keypair.create()).did();
  return xrpc('com.atproto.space.authorizeSpaceSync', {
    json: { space, delegationToken, credentialKey },
  });
}

for (const oauth of [ownerOAuth, memberOAuth]) {
  const result = await ok(issueCredential(oauth), 'Space read credential');
  assert.ok(typeof (await result.json()).credential === 'string');
}
const forbidden = await issueCredential(outsiderOAuth);
assert.equal(forbidden.status, 400);
assert.ok(['AccountNotAuthorized', 'SpaceNotFound'].includes((await forbidden.json()).error));
console.log('PASS OAuth PAR, consent, S256 and DPoP across all three actors; Space grants to owner/member, denial to outsider');

const oauthStar = new URL('/xrpc/com.atproto.space.getRepo', pds);
oauthStar.search = new URLSearchParams(starParams);
const oauthExport = await ok(ownerOAuth(oauthStar), 'OAuth owner STAR export');
assert.equal(oauthExport.headers.get('content-type'), 'application/vnd.dasl.star');
assert.deepEqual(new Uint8Array(await oauthExport.arrayBuffer()), starBytes);
console.log('PASS owner OAuth STAR bytes match the independent password-session export');
