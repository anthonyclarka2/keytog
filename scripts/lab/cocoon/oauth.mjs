import assert from 'node:assert/strict';

const utf8 = new TextEncoder();
const base64Url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
const encode = (value) => base64Url(utf8.encode(JSON.stringify(value)));
const hash = async (value) => base64Url(await crypto.subtle.digest('SHA-256', utf8.encode(value)));

function request(url, options) {
  return fetch(url, { ...options, redirect: 'manual', signal: AbortSignal.timeout(15_000) });
}

async function keySession() {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', keys.publicKey);
  const header = encode({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } });
  let nonce;
  return async function send(url, { form, accessToken } = {}) {
    const htm = form ? 'POST' : 'GET';
    const target = new URL(url);
    const htu = target.origin + target.pathname;
    for (let attempt = 0; attempt < 2; attempt++) {
      const claims = { jti: crypto.randomUUID(), htm, htu, iat: Math.floor(Date.now() / 1000) };
      if (nonce) claims.nonce = nonce;
      if (accessToken) claims.ath = await hash(accessToken);
      const message = `${header}.${encode(claims)}`;
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, utf8.encode(message));
      const headers = { DPoP: `${message}.${base64Url(signature)}` };
      if (accessToken) headers.Authorization = `DPoP ${accessToken}`;
      const response = await request(target, { method: htm, body: form, headers });
      const newNonce = response.headers.get('DPoP-Nonce');
      if (newNonce) nonce = newNonce;
      if (attempt === 0 && newNonce && [400, 401].includes(response.status)) {
        const { error } = await response.clone().json().catch(() => ({}));
        if (error === 'use_dpop_nonce') {
          await response.body?.cancel();
          continue;
        }
      }
      return response;
    }
  };
}

async function push(issuer, handle, scope) {
  const send = await keySession();
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const state = crypto.randomUUID();
  const redirectUri = 'http://127.0.0.1:19111/callback';
  // Cocoon's native development client uses virtual metadata. Consume the
  // callback redirect locally and never contact the loopback URI.
  const client = new URL('http://localhost');
  client.search = new URLSearchParams({ redirect_uri: redirectUri, scope });
  const query = { client_id: client.href, redirect_uri: redirectUri };
  const response = await send(new URL('/oauth/par', issuer), {
    form: new URLSearchParams({
      ...query,
      scope,
      state,
      login_hint: handle,
      response_type: 'code',
      code_challenge: await hash(verifier),
      code_challenge_method: 'S256',
    }),
  });
  return { response, send, verifier, state, redirectUri, query };
}

export async function rejectUnresolvableScope(issuer, handle, scope) {
  const { response } = await push(issuer, handle, scope);
  assert.equal(response.status, 400, 'unresolvable OAuth Space type');
  assert.equal((await response.json()).error, 'invalid_scope');
}

export async function authorize(issuer, account, scope) {
  const { response, send, verifier, state, redirectUri, query } = await push(issuer, account.handle, scope);
  assert.equal(response.status, 201, 'OAuth PAR');
  const { request_uri } = await response.json();
  assert.ok(typeof request_uri === 'string');
  const params = new URLSearchParams({ client_id: query.client_id, request_uri });
  const landing = await request(new URL(`/oauth/authorize?${params}`, issuer));
  assert.equal(landing.status, 303, 'OAuth redirect to sign-in');
  assert.equal(new URL(landing.headers.get('location'), issuer).pathname, '/account/signin');

  const signin = await request(new URL('/account/signin', issuer), {
    method: 'POST',
    body: new URLSearchParams({
      username: account.handle, password: account.password, query_params: params.toString(),
    }),
  });
  assert.equal(signin.status, 303, 'OAuth sign-in');
  assert.equal(new URL(signin.headers.get('location'), issuer).pathname, '/oauth/authorize');
  const cookie = signin.headers.getSetCookie().map((header) => header.split(';', 1)[0]).join('; ');
  assert.ok(cookie.length > 0, 'OAuth account session cookie');
  const consent = await request(new URL('/oauth/authorize', issuer), {
    method: 'POST',
    headers: { cookie },
    body: new URLSearchParams({ request_uri, accept_or_reject: 'accept' }),
  });
  assert.equal(consent.status, 303, 'OAuth consent');
  const callback = new URL(consent.headers.get('location'));
  assert.equal(callback.origin + callback.pathname, redirectUri);
  assert.equal(callback.searchParams.get('iss'), issuer);
  assert.equal(callback.searchParams.get('state'), state);
  const code = callback.searchParams.get('code');
  assert.ok(code, 'OAuth callback code');
  const token = await send(new URL('/oauth/token', issuer), {
    form: new URLSearchParams({
      ...query, code, code_verifier: verifier, grant_type: 'authorization_code',
    }),
  });
  assert.equal(token.status, 200, 'OAuth code exchange');
  const grant = await token.json();
  assert.equal(grant.sub, account.did);
  assert.equal(grant.token_type.toLowerCase(), 'dpop');
  assert.ok(typeof grant.access_token === 'string');
  assert.ok(grant.scope.split(' ').includes(scope.split(' ')[1]));
  return (url) => send(url, { accessToken: grant.access_token });
}

export async function authorizeWithGrant(issuer, account, scope) {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', keys.privateKey);
  const { kty, crv, x, y } = jwk;
  const header = encode({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } });
  let nonce;
  const send = async (url, { form, accessToken } = {}) => {
    const htm = form ? 'POST' : 'GET';
    const target = new URL(url);
    const htu = target.origin + target.pathname;
    for (let attempt = 0; attempt < 2; attempt++) {
      const claims = { jti: crypto.randomUUID(), htm, htu, iat: Math.floor(Date.now() / 1000) };
      if (nonce) claims.nonce = nonce;
      if (accessToken) claims.ath = await hash(accessToken);
      const message = `${header}.${encode(claims)}`;
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, utf8.encode(message));
      const headers = { DPoP: `${message}.${base64Url(signature)}` };
      if (accessToken) headers.Authorization = `DPoP ${accessToken}`;
      const response = await request(target, { method: htm, body: form, headers });
      const newNonce = response.headers.get('DPoP-Nonce');
      if (newNonce) nonce = newNonce;
      if (attempt === 0 && newNonce && [400, 401].includes(response.status)) {
        const { error } = await response.clone().json().catch(() => ({}));
        if (error === 'use_dpop_nonce') {
          await response.body?.cancel();
          continue;
        }
      }
      return response;
    }
  };
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)));
  const state = crypto.randomUUID();
  const redirectUri = 'http://127.0.0.1:19111/callback';
  const client = new URL('http://localhost');
  client.search = new URLSearchParams({ redirect_uri: redirectUri, scope });
  const query = { client_id: client.href, redirect_uri: redirectUri };
  const par = await send(new URL('/oauth/par', issuer), {
    form: new URLSearchParams({
      ...query,
      scope,
      state,
      login_hint: account.handle,
      response_type: 'code',
      code_challenge: await hash(verifier),
      code_challenge_method: 'S256',
    }),
  });
  assert.equal(par.status, 201, 'OAuth PAR');
  const { request_uri } = await par.json();
  const params = new URLSearchParams({ client_id: query.client_id, request_uri });
  await request(new URL(`/oauth/authorize?${params}`, issuer));
  const signin = await request(new URL('/account/signin', issuer), {
    method: 'POST',
    body: new URLSearchParams({
      username: account.handle, password: account.password, query_params: params.toString(),
    }),
  });
  const cookie = signin.headers.getSetCookie().map((h) => h.split(';', 1)[0]).join('; ');
  const consent = await request(new URL('/oauth/authorize', issuer), {
    method: 'POST',
    headers: { cookie },
    body: new URLSearchParams({ request_uri, accept_or_reject: 'accept' }),
  });
  const callback = new URL(consent.headers.get('location'));
  const code = callback.searchParams.get('code');
  const token = await send(new URL('/oauth/token', issuer), {
    form: new URLSearchParams({
      ...query, code, code_verifier: verifier, grant_type: 'authorization_code',
    }),
  });
  assert.equal(token.status, 200, 'OAuth code exchange');
  const grant = await token.json();
  const rawD = Uint8Array.from(atob(jwk.d.replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0));
  const dpopBase64 = btoa(String.fromCharCode(...rawD));
  return { clientId: query.client_id, grant, dpopBase64, send: (url) => send(url, { accessToken: grant.access_token }) };
}
