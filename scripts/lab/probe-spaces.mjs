const pds = 'https://pds-space1.atmosbox.test';
const plc = 'https://plc.atmosbox.test';
const prepared = Deno.args[0] === '--prepared';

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
if (prepared) {
  const metadata = await json(`${pds}/.well-known/oauth-authorization-server`);
  if (
    metadata.issuer !== pds ||
    metadata.pushed_authorization_request_endpoint !== `${pds}/oauth/par` ||
    metadata.token_endpoint !== `${pds}/oauth/token` ||
    !metadata.code_challenge_methods_supported?.includes('S256') ||
    !metadata.dpop_signing_alg_values_supported?.includes('ES256')
  ) {
    throw new Error('Unexpected issuer or OAuth capabilities');
  }
  console.log('Private issuer advertises PAR, PKCE S256 and DPoP ES256.');
}

const dids = new Set();
for (const index of prepared ? [1, 2, 3] : [1]) {
  const { did } = await json(
    `${pds}/xrpc/com.atproto.identity.resolveHandle?handle=user${index}.pds-space1.atmosbox.test`,
  );
  if (!/^did:plc:[a-z2-7]{24}$/.test(did) || dids.has(did)) {
    throw new Error('Expected distinct local PLC identities');
  }
  dids.add(did);
  const doc = await json(`${plc}/${did}`);
  if (
    doc.id !== did ||
    !doc.verificationMethod?.some((method) => method.id === `${did}#atproto_kem`)
  ) {
    throw new Error('The preview PDS did not publish a KEM key to local PLC');
  }
}
console.log(
  `Spaces route requires authentication and ${dids.size} fixture DIDs have KEM keys.`,
);
