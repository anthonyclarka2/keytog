import assert from 'node:assert/strict';

const pds = 'https://pds1.atmosbox.test';
const plc = 'https://plc.atmosbox.test';
const handle = 'user1.pds1.atmosbox.test';
const collection = 'com.atproto.lexicon.schema';
const lexiconDir = '/keytog-lexicons';
const [mode] = Deno.args;
assert.ok(mode === 'seed' || mode === 'verify', 'Expected seed or verify');

async function request(url, { body, access } = {}) {
  const response = await fetch(url, {
    method: body ? 'POST' : 'GET',
    headers: {
      ...(body ? { 'content-type': 'application/json' } : {}),
      ...(access ? { authorization: `Bearer ${access}` } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
    redirect: 'error',
    signal: AbortSignal.timeout(15_000),
  });
  assert.ok(response.ok, `HTTP ${response.status} at ${new URL(url).pathname}`);
  return response.json();
}

const { accounts } = JSON.parse(
  await Deno.readTextFile('/state/accounts.json'),
);
const authority = accounts[handle];
assert.ok(authority?.phase === 'ready' && authority.pds === 'pds1');
assert.match(authority.did, /^did:plc:[a-z2-7]{24}$/);
const doc = await request(`${plc}/${authority.did}`);
assert.equal(doc.id, authority.did);
assert.ok(
  doc.service?.some((service) =>
    (service.id === '#atproto_pds' ||
      service.id === `${authority.did}#atproto_pds`) &&
    service.serviceEndpoint === pds
  ),
  'Lexicon authority must resolve to the private public-repo PDS',
);

let access;
if (mode === 'seed') {
  const session = await request(
    `${pds}/xrpc/com.atproto.server.createSession`,
    {
      body: { identifier: handle, password: authority.password },
    },
  );
  assert.equal(session.did, authority.did);
  access = session.accessJwt;
  assert.ok(typeof access === 'string' && access.length > 0);
} else {
  const delegations = await Deno.resolveDns('_lexicon.keytog.dev.', 'TXT');
  assert.deepEqual(
    delegations,
    [[`did=${authority.did}`]],
    'Expected private DNS delegation',
  );
}

const spaces = new Set(['dev.keytog.castleSpace', 'dev.keytog.keepSpace']);
const files = [];
for await (const entry of Deno.readDir(lexiconDir)) {
  if (entry.isFile && /^[a-z][a-z_]+\.json$/.test(entry.name)) {
    files.push(entry.name);
  }
}
for (const file of files.sort()) {
  const lexicon = JSON.parse(await Deno.readTextFile(`${lexiconDir}/${file}`));
  assert.match(lexicon.id, /^dev\.keytog\.[A-Za-z][A-Za-z0-9]*$/);
  if (lexicon.defs?.main?.type === 'space') spaces.delete(lexicon.id);
  const record = { ...lexicon, $type: collection };
  if (mode === 'seed') {
    await request(`${pds}/xrpc/com.atproto.repo.putRecord`, {
      body: { repo: authority.did, collection, rkey: lexicon.id, record },
      access,
    });
  }
  const query = new URLSearchParams({
    repo: authority.did,
    collection,
    rkey: lexicon.id,
  });
  const result = await request(
    `${pds}/xrpc/com.atproto.repo.getRecord?${query}`,
  );
  assert.deepEqual(result.value, record, `Lexicon readback for ${lexicon.id}`);
}
assert.equal(spaces.size, 0, 'Missing the Castle or Keep Space Type Lexicon');
console.log(
  `Private lexicon ${mode} passed for ${files.length} schema records.`,
);
