const pds = 'https://pds-space1.atmosbox.test';
const plc = 'https://plc.atmosbox.test';

async function request(url) {
  return fetch(url, { redirect: 'error', signal: AbortSignal.timeout(10_000) });
}

async function json(url) {
  const response = await request(url);
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} at ${new URL(url).pathname}`);
  }
  return response.json();
}

const route = await request(`${pds}/xrpc/com.atproto.space.listSpaces`);
if (route.status !== 401) {
  throw new Error(
    `Expected Spaces list route to require authentication, got HTTP ${route.status}`,
  );
}
const { did } = await json(
  `${pds}/xrpc/com.atproto.identity.resolveHandle?handle=user1.pds-space1.atmosbox.test`,
);
if (!/^did:plc:[a-z2-7]{24}$/.test(did)) {
  throw new Error('Expected a local PLC identity');
}
const doc = await json(`${plc}/${did}`);
if (
  doc.id !== did ||
  !doc.verificationMethod?.some((method) => method.id === `${did}#atproto_kem`)
) {
  throw new Error('The preview PDS did not publish a KEM key to local PLC');
}
console.log(
  'Spaces route requires authentication and the fixture DID has a KEM key.',
);
