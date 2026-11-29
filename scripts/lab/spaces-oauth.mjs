// Synthetic-account driver for the pinned reference PDS. Authorization uses
// the provider's same-origin sign-in and consent API, with a fresh cookie jar.
export const issuer = 'https://pds-space1.atmosbox.test';
const clientId = 'https://keytog.atmosbox.internal/oauth-client-metadata.json';
const redirectUri = 'https://keytog.atmosbox.internal/oauth/callback';
const providerApi = '/@atproto/oauth-provider/~api';
const ownerScopes = [
  'atproto',
  'blob:application/octet-stream',
  'space:dev.keytog.castleSpace?authority=self&skey=*&collection=dev.keytog.citem&action=read&action=create&action=delete&manage=create&manage=update&manage=delete',
  'space:dev.keytog.keepSpace?authority=self&skey=self&collection=dev.keytog.kitem&action=read&manage=create&manage=update&manage=delete',
];
const readerScopes = [
  'atproto',
  'space:dev.keytog.castleSpace?authority=*&skey=*&collection=dev.keytog.citem&action=read',
];

export class FixtureError extends Error {}

export function requireThat(condition, message) {
  if (!condition) throw new FixtureError(message);
}

export function encode(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

function base64url(bytes) {
  return encode(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(
    /=+$/,
    '',
  );
}

function decodeBase64url(value) {
  return Uint8Array.from(
    atob(value.replaceAll('-', '+').replaceAll('_', '/')),
    (char) => char.charCodeAt(0),
  );
}

function p256Did(x, y) {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const point = Uint8Array.of(
    0x80,
    0x24,
    0x02 | (decodeBase64url(y)[31] & 1),
    ...decodeBase64url(x),
  );
  let value = point.reduce(
    (accumulator, byte) => (accumulator << 8n) | BigInt(byte),
    0n,
  );
  let encoded = '';
  while (value) {
    encoded = alphabet[Number(value % 58n)] + encoded;
    value /= 58n;
  }
  return `did:key:z${encoded}`;
}

const text = new TextEncoder();
const random = () => base64url(crypto.getRandomValues(new Uint8Array(32)));
const digest = async (value) =>
  base64url(await crypto.subtle.digest('SHA-256', text.encode(value)));

function canonicalScope(scope, self) {
  if (!scope.startsWith('space:')) return scope;
  const [type, query] = scope.split('?');
  const params = new URLSearchParams(query);
  if (!params.has('skey')) params.set('skey', '*');
  if (
    self && (params.get('authority') === 'self' || !params.has('authority'))
  ) {
    params.set('authority', self);
  }
  return `${type}?${
    [...params].map(([key, value]) => `${key}=${value}`).sort().join('&')
  }`;
}

function validateTokens(tokens, did, scopes) {
  requireThat(
    tokens.sub === did && tokens.token_type?.toLowerCase() === 'dpop' &&
      tokens.access_token && tokens.refresh_token,
    'Token response did not bind DPoP and both credentials to the expected DID',
  );
  const granted = new Set(
    tokens.scope?.split(' ').map((value) => canonicalScope(value)),
  );
  requireThat(
    granted.size === scopes.length &&
      scopes.every((requested) => granted.has(canonicalScope(requested, did))),
    'Token scopes differ from the requested fixture scopes',
  );
}

export function request(url, options = {}) {
  return fetch(url, {
    ...options,
    redirect: 'manual',
    signal: AbortSignal.timeout(15_000),
  });
}

export async function checkedJson(response, name) {
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const code = [
        'invalid_request',
        'invalid_scope',
        'invalid_client',
        'invalid_grant',
        'invalid_dpop_proof',
        'use_dpop_nonce',
        'access_denied',
        'unauthorized',
      ].includes(body.error)
      ? ` (${body.error})`
      : '';
    throw new FixtureError(`${name} returned HTTP ${response.status}${code}`);
  }
  return response.json();
}

export async function dpopSession() {
  const algorithm = { name: 'ECDSA', namedCurve: 'P-256' };
  const keys = await crypto.subtle.generateKey(algorithm, true, [
    'sign',
    'verify',
  ]);
  const { kty, crv, x, y } = await crypto.subtle.exportKey(
    'jwk',
    keys.publicKey,
  );
  const { d } = await crypto.subtle.exportKey('jwk', keys.privateKey);
  const seed = atob(d.replaceAll('-', '+').replaceAll('_', '/') + '=');
  requireThat(seed.length === 32, 'Unexpected ES256 key size');
  const header = base64url(
    text.encode(
      JSON.stringify({
        typ: 'dpop+jwt',
        alg: 'ES256',
        jwk: { kty, crv, x, y },
      }),
    ),
  );
  const nonces = new Map();
  const sign = (message) =>
    crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keys.privateKey,
      text.encode(message),
    );

  async function send(url, options = {}) {
    const { method = 'GET', headers = {}, body, accessToken } = options;
    const location = new URL(url);
    const origin = location.origin;
    location.search = '';
    location.hash = '';
    for (let attempt = 0; attempt < 2; attempt++) {
      const claims = {
        jti: random(),
        htm: method,
        htu: location.href,
        iat: Math.floor(Date.now() / 1000),
      };
      if (nonces.has(origin)) claims.nonce = nonces.get(origin);
      if (accessToken) claims.ath = await digest(accessToken);
      const unsigned = `${header}.${
        base64url(text.encode(JSON.stringify(claims)))
      }`;
      const signature = await sign(unsigned);
      const response = await request(url, {
        method,
        body,
        headers: {
          ...headers,
          DPoP: `${unsigned}.${base64url(signature)}`,
          ...(accessToken ? { Authorization: `DPoP ${accessToken}` } : {}),
        },
      });
      const nonce = response.headers.get('DPoP-Nonce');
      if (nonce) nonces.set(origin, nonce);
      if (
        attempt === 0 && nonce &&
        (response.status === 400 || response.status === 401)
      ) {
        const error = await response.clone().json().catch(() => ({}));
        if (
          error.error === 'use_dpop_nonce' ||
          /error="use_dpop_nonce"/.test(
            response.headers.get('WWW-Authenticate') ?? '',
          )
        ) {
          await response.body?.cancel();
          continue;
        }
      }
      return response;
    }
    throw new FixtureError('DPoP nonce retry exhausted');
  }

  return { seed: btoa(seed), send, sign, didKey: p256Did(x, y) };
}

async function consent(authorizationUrl, account) {
  const cookies = new Map();
  function collect(response) {
    for (const cookie of response.headers.getSetCookie()) {
      const pair = cookie.split(';', 1)[0];
      const equals = pair.indexOf('=');
      const name = pair.slice(0, equals);
      const value = pair.slice(equals + 1);
      if (value) cookies.set(name, value);
      else cookies.delete(name);
    }
  }
  function cookieHeader() {
    return [...cookies].map(([name, value]) => `${name}=${value}`).join('; ');
  }

  const page = await request(authorizationUrl, {
    headers: {
      Accept: 'text/html',
      'Sec-Fetch-Mode': 'navigate',
      'Sec-Fetch-Site': 'none',
      'Sec-Fetch-Dest': 'document',
    },
  });
  if (page.status === 303 && page.headers.has('Location')) {
    const location = new URL(page.headers.get('Location'), issuer);
    const error = location.searchParams.get('error');
    const safe = [
        'invalid_request',
        'invalid_scope',
        'login_required',
        'interaction_required',
        'server_error',
        'access_denied',
      ].includes(error)
      ? ` (${error})`
      : '';
    const description = location.searchParams.get('error_description');
    const reason = [
        'Unable to retrieve space declarations',
        'Unable to retrieve permission sets',
      ].includes(description)
      ? `: ${description}`
      : '';
    throw new FixtureError(
      `Authorization page redirected before sign-in${safe}${reason}`,
    );
  }
  requireThat(
    page.status === 200,
    `Authorization page returned HTTP ${page.status}`,
  );
  collect(page);
  await page.body?.cancel();
  requireThat(
    cookies.has('csrf-token'),
    'Authorization page did not initialize CSRF',
  );

  async function post(path, body, authorization) {
    const response = await request(`${issuer}${providerApi}${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookieHeader(),
        'X-CSRF-Token': cookies.get('csrf-token'),
        Origin: issuer,
        Referer: authorizationUrl.href,
        'Sec-Fetch-Mode': 'same-origin',
        'Sec-Fetch-Site': 'same-origin',
        ...(authorization ? { Authorization: `Bearer ${authorization}` } : {}),
      },
      body: JSON.stringify(body),
    });
    collect(response);
    return checkedJson(response, path);
  }

  const session = await post('/sign-in', {
    locale: 'en',
    identifier: account.handle,
    password: account.password,
    remember: false,
  });
  requireThat(
    session.account?.did === account.did && session.ephemeralToken,
    'Sign-in did not authenticate the expected account',
  );
  const consentResult = await post(
    '/consent',
    { did: account.did },
    session.ephemeralToken,
  );
  requireThat(
    typeof consentResult.url === 'string',
    'Consent did not return a redirect',
  );
  const next = new URL(consentResult.url);
  requireThat(
    next.origin === issuer && next.pathname === '/oauth/authorize/redirect' &&
      next.searchParams.get('redirect_uri') === redirectUri,
    'Consent returned an unexpected redirect',
  );
  const redirect = await request(next, {
    headers: {
      Cookie: cookieHeader(),
      Referer: authorizationUrl.href,
      'Sec-Fetch-Mode': 'navigate',
      'Sec-Fetch-Site': 'same-origin',
      'Sec-Fetch-Dest': 'document',
    },
  });
  const callback = redirect.headers.get('Location');
  await redirect.body?.cancel();
  requireThat(
    redirect.status === 303 && callback,
    `Consent redirect returned HTTP ${redirect.status}`,
  );
  return callback;
}

async function authorize(account, scopes, checkRefresh) {
  const session = await dpopSession();
  const verifier = random();
  const state = random();
  const scope = scopes.join(' ');
  const par = await checkedJson(
    await session.send(`${issuer}/oauth/par`, {
      method: 'POST',
      body: new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope,
        state,
        login_hint: account.did,
        code_challenge_method: 'S256',
        code_challenge: await digest(verifier),
      }),
    }),
    'PAR',
  );
  requireThat(
    typeof par.request_uri === 'string' &&
      par.request_uri.startsWith('urn:ietf:params:oauth:request_uri:'),
    'Invalid PAR response',
  );
  const url = new URL(`${issuer}/oauth/authorize`);
  url.search = new URLSearchParams({
    client_id: clientId,
    request_uri: par.request_uri,
  });
  const callback = new URL(await consent(url, account));
  const query = callback.searchParams;
  requireThat(
    `${callback.origin}${callback.pathname}` === redirectUri &&
      query.get('iss') === issuer && query.get('state') === state,
    'OAuth callback binding mismatch',
  );
  const code = query.get('code');
  requireThat(
    code && !query.has('error'),
    'Consent did not grant an authorization code',
  );
  const tokens = await checkedJson(
    await session.send(`${issuer}/oauth/token`, {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: clientId,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
      }),
    }),
    'Token exchange',
  );
  validateTokens(tokens, account.did, scopes);
  if (!checkRefresh) return { tokens, session };

  const rotated = await checkedJson(
    await session.send(`${issuer}/oauth/token`, {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: clientId,
        refresh_token: tokens.refresh_token,
      }),
    }),
    'DPoP token refresh',
  );
  validateTokens(rotated, account.did, scopes);
  requireThat(
    rotated.refresh_token !== tokens.refresh_token,
    'Refresh token did not rotate',
  );
  console.log(
    'Owner DPoP refresh rotated the token while preserving subject and scopes',
  );
  return { tokens: rotated, session };
}

export async function fixtureSessions(output) {
  requireThat(
    output,
    'Usage: spaces-oauth.mjs NEW_OUTPUT_DIRECTORY',
  );
  const metadata = await checkedJson(
    await request(`${issuer}/.well-known/oauth-authorization-server`),
    'Issuer metadata',
  );
  requireThat(
    metadata.issuer === issuer &&
      metadata.authorization_endpoint === `${issuer}/oauth/authorize` &&
      metadata.pushed_authorization_request_endpoint ===
        `${issuer}/oauth/par` &&
      metadata.token_endpoint === `${issuer}/oauth/token` &&
      metadata.dpop_signing_alg_values_supported?.includes('ES256') &&
      metadata.code_challenge_methods_supported?.includes('S256'),
    'Unexpected authorization server configuration',
  );
  const client = await checkedJson(await request(clientId), 'Client metadata');
  requireThat(
    client.client_id === clientId &&
      client.redirect_uris?.includes(redirectUri),
    'Unexpected lab client registration',
  );
  const { accounts } = JSON.parse(
    await Deno.readTextFile('/state/accounts.json'),
  );
  const verified = [];
  for (const [index, role] of ['owner', 'member', 'outsider'].entries()) {
    const handle = `user${index + 1}.pds-space1.atmosbox.test`;
    const account = accounts?.[handle];
    requireThat(
      account?.handle === handle &&
        /^did:plc:[a-z2-7]{24}$/.test(account.did) && account.password,
      `Missing seeded ${role} account`,
    );
    requireThat(
      verified.every((entry) => entry.did !== account.did),
      'Fixture roles must use distinct accounts',
    );
    const { tokens, session } = await authorize(
      account,
      role === 'owner' ? ownerScopes : readerScopes,
      role === 'owner',
    );
    verified.push({ role, did: account.did, tokens, session });
    console.log(
      `${role}: verified issuer, PAR, sign-in, consent, DPoP, callback, DID and scopes`,
    );
  }
  await Deno.mkdir(output, { mode: 0o700 });
  for (const { role, did, tokens, session } of verified) {
    const directory = `${output}/${role}`;
    await Deno.mkdir(directory, { mode: 0o700 });
    for (
      const [name, value] of Object.entries({
        did,
        'access-token': tokens.access_token,
        'refresh-token': tokens.refresh_token,
        'dpop-key': session.seed,
      })
    ) {
      await Deno.writeTextFile(`${directory}/${name}`, `${value}\n`, {
        createNew: true,
        mode: 0o600,
      });
    }
  }
  return Object.fromEntries(verified.map((entry) => [entry.role, entry]));
}

if (import.meta.main) {
  try {
    requireThat(
      Deno.args.length === 1,
      'Usage: spaces-oauth.mjs NEW_OUTPUT_DIRECTORY',
    );
    await fixtureSessions(Deno.args[0]);
  } catch (error) {
    // The runtime may include URLs, request parts or paths in exception text.
    // Only report predefined failures produced by this fixture.
    console.error(
      error instanceof FixtureError ? error.message : 'OAuth fixture failed',
    );
    Deno.exit(1);
  }
}
