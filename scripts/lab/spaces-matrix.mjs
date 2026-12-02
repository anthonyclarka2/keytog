import {
  checkedJson,
  dpopSession,
  encode,
  FixtureError,
  fixtureSessions,
  issuer,
  request,
  requireThat,
} from './spaces-oauth.mjs';

const collection = 'dev.keytog.citem';
const castleType = 'dev.keytog.castleSpace';
const keepType = 'dev.keytog.keepSpace';

function xrpc(nsid, params) {
  const url = new URL(`${issuer}/xrpc/com.atproto.${nsid}`);
  url.search = new URLSearchParams(params);
  return url;
}

function get(actor, nsid, params) {
  const url = xrpc(nsid, params);
  return actor
    ? actor.session.send(url, { accessToken: actor.tokens.access_token })
    : request(url);
}

function post(actor, nsid, body, mime = 'application/json') {
  return actor.session.send(xrpc(nsid), {
    method: 'POST',
    headers: { 'Content-Type': mime },
    body: mime === 'application/json' ? JSON.stringify(body) : body,
    accessToken: actor.tokens.access_token,
  });
}

async function expectStatus(response, allowed, label, errors = []) {
  const { status } = response;
  if (status === 400 && errors.length) {
    const { error } = await response.json();
    requireThat(errors.includes(error), `${label}: unexpected XRPC error`);
    console.log(`${label}: HTTP ${status} ${error}`);
    return;
  }
  await response.body?.cancel();
  requireThat(allowed.includes(status), `${label}: unexpected HTTP ${status}`);
  console.log(`${label}: HTTP ${status}`);
}

async function authorizeCredential(actor, space, signingKey) {
  const { token } = await checkedJson(
    await get(actor, 'space.getDelegationToken', { space }),
    `${actor.role} delegation`,
  );
  requireThat(
    typeof token === 'string' && token.length > 0,
    'Missing delegation token',
  );
  return request(xrpc('space.authorizeSpaceSync'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      space,
      delegationToken: token,
      credentialKey: signingKey.didKey,
    }),
  });
}

async function credentialBlob(params, audience, credential, signingKey) {
  const authorization = `Atproto-Space-Credential ${credential}`;
  const coverage =
    '("authorization" "atproto-space-audience");tag="atproto-space-credential"';
  const base =
    `"authorization": ${authorization}\n"atproto-space-audience": ${audience}\n"@signature-params": ${coverage}`;
  const signature = await signingKey.sign(base);
  return request(xrpc('space.getBlob', params), {
    headers: {
      Authorization: authorization,
      'Atproto-Space-Audience': audience,
      'Signature-Input': `sig=${coverage}`,
      Signature: `sig=:${encode(signature)}:`,
    },
  });
}

async function expectBytes(response, expected, label) {
  const bytes = new Uint8Array(await response.arrayBuffer());
  requireThat(
    response.ok && bytes.length === expected.length &&
      bytes.every((byte, i) => byte === expected[i]),
    `${label}: unexpected HTTP status or bytes`,
  );
  console.log(`${label}: exact bytes verified`);
}

async function run(output, verifyStar) {
  const { owner, member, outsider } = await fixtureSessions(output);
  const repo = owner.did;
  const nonce = crypto.randomUUID().replaceAll('-', '');
  const skey = `lab-${nonce}`;
  const castle = `at:space/${repo}/${castleType}/${skey}`;
  const keep = `at:space/${repo}/${keepType}/self`;
  const record = { space: castle, repo, collection, rkey: nonce };
  const denied = [401, 403, 404];
  const hidden = [...denied, 400]; // This image serves BlobNotFound as HTTP 400.
  const blobMissing = ['BlobNotFound'];
  const created = [];
  try {
    for (
      const [spaceType, key, reference, policy] of [
        [castleType, skey, castle, {
          $type: 'com.atproto.memberspace.policy',
          publicRead: false,
          publicWrite: false,
          publishPolicy: false,
          publishMembers: false,
        }],
        [keepType, 'self', keep, { $type: 'com.atproto.personalspace.policy' }],
      ]
    ) {
      const result = await checkedJson(
        await post(owner, 'space.createSpace', {
          spaceType,
          skey: key,
          policy,
        }),
        `${spaceType} create`,
      );
      requireThat(
        result.space === reference,
        `${spaceType} returned the wrong Space`,
      );
      created.push(reference);
      console.log(`${spaceType}: created`);
    }

    // Prove the same token fails when presented with another DPoP key.
    const wrongKey = { ...owner, session: await dpopSession() };
    await expectStatus(
      await get(wrongKey, 'space.getSpace', { space: castle }),
      [401, 403],
      'Wrong DPoP key rejected',
    );
    await expectStatus(await get(owner, 'space.getSpace', { space: castle }), [
      200,
    ], 'Correct DPoP key accepted');
    await expectStatus(
      await post(owner, 'memberspace.putMembers', {
        space: castle,
        members: [{ did: member.did, read: true, write: false }],
      }),
      [200, 204],
      'Reader admitted',
    );

    const bytes = crypto.getRandomValues(new Uint8Array(64));
    const uploaded = await checkedJson(
      await post(owner, 'repo.uploadBlob', bytes, 'application/octet-stream'),
      'Blob upload',
    );
    const blob = uploaded.blob;
    const cid = blob?.ref?.$link;
    requireThat(
      typeof cid === 'string' && blob.size === bytes.length &&
        blob.mimeType === 'application/octet-stream',
      'Invalid staging blob reference',
    );
    const publicBlob = { did: repo, cid };
    const privateBlob = { space: castle, repo, cid };
    await expectStatus(
      await get(null, 'sync.getBlob', publicBlob),
      hidden,
      'Staged blob withheld from the public route',
      blobMissing,
    );

    await expectStatus(
      await post(owner, 'space.createRecord', {
        ...record,
        validate: false,
        record: { $type: collection, blob },
      }),
      [200, 201],
      'Private record associates the blob',
    );
    const stored = await checkedJson(
      await get(owner, 'space.getRecord', record),
      'Owner record read',
    );
    requireThat(
      stored.value?.blob?.ref?.$link === cid,
      'Owner received the wrong record',
    );
    await expectBytes(
      await get(owner, 'space.getBlob', privateBlob),
      bytes,
      'Owner private blob read',
    );
    const memberKey = await dpopSession();
    const memberGrant = await checkedJson(
      await authorizeCredential(member, castle, memberKey),
      'Member read credential',
    );
    requireThat(
      typeof memberGrant.credential === 'string',
      'Member read credential missing',
    );
    await expectBytes(
      await credentialBlob(
        privateBlob,
        repo,
        memberGrant.credential,
        memberKey,
      ),
      bytes,
      'Member private blob read with Space credential',
    );
    await expectStatus(
      await credentialBlob(
        privateBlob,
        repo,
        memberGrant.credential,
        await dpopSession(),
      ),
      [401, 403],
      'Wrong Space credential key rejected',
    );
    await expectStatus(
      await authorizeCredential(outsider, castle, await dpopSession()),
      [...denied, 400],
      'Outsider Space credential denied',
      ['AccountNotAuthorized', 'SpaceNotFound'],
    );
    await expectStatus(
      await get(outsider, 'space.getRecord', record),
      [...denied, 400],
      'Outsider record read denied',
      ['RepoNotFound'],
    );
    await expectStatus(
      await get(outsider, 'space.getBlob', privateBlob),
      [...denied, 400],
      'Outsider blob read denied',
      ['RepoNotFound', 'BlobNotFound'],
    );
    await expectStatus(
      await get(null, 'sync.getBlob', publicBlob),
      hidden,
      'Associated blob withheld from the public route',
      blobMissing,
    );

    const star = await get(owner, 'space.getRepo', { space: castle, repo });
    const archive = new Uint8Array(await star.arrayBuffer());
    requireThat(
      star.ok &&
        star.headers.get('Content-Type')?.startsWith(
          'application/vnd.dasl.star',
        ) &&
        archive.length > 4 && [0x2a, 0x6c, 0x01, 0x00].every((byte, i) =>
          archive[i] === byte
        ),
      'Authenticated STAR export did not return a STAR archive',
    );
    console.log(
      'Authenticated STAR transport passed (media type and framing verified)',
    );
    await expectStatus(
      await get(outsider, 'space.getRepo', { space: castle, repo }),
      [...denied, 400],
      'Outsider STAR export denied',
      ['RepoNotFound'],
    );
    if (verifyStar) {
      for (
        const [name, value] of [['space-ref', castle], ['record-key', nonce]]
      ) {
        await Deno.writeTextFile(`${output}/${name}`, `${value}\n`, {
          createNew: true,
          mode: 0o600,
        });
      }
      const verifier = new Deno.Command('/keytog-star', {
        args: ['--ignored', '--exact', 'live_space_star', '--nocapture'],
        env: { KEYTOG_SPACE_STAR_FIXTURE: output },
        stdout: 'inherit',
        stderr: 'inherit',
      });
      requireThat(
        (await verifier.spawn().status).success,
        'Keytog STAR verification failed',
      );
    } else {
      console.log(
        'Keytog STAR verification skipped. Set KEYTOG_LAB_STAR_TEST to enable it.',
      );
    }

    await expectStatus(await post(owner, 'space.deleteRecord', record), [
      200,
      204,
    ], 'Private record deleted');
    await expectStatus(
      await get(null, 'sync.getBlob', publicBlob),
      hidden,
      'Deleted association withheld from the public route',
      blobMissing,
    );
    await expectStatus(
      await get(owner, 'space.getBlob', privateBlob),
      hidden,
      'Deleted association withheld from the private route',
      blobMissing,
    );
  } finally {
    for (const space of created.reverse()) {
      await expectStatus(await post(owner, 'space.deleteSpace', { space }), [
        200,
        204,
      ], 'Fixture Space deleted');
    }
  }
}

try {
  requireThat(
    Deno.args.length === 1 ||
      (Deno.args.length === 2 && Deno.args[1] === '--require-star'),
    'Usage: spaces-matrix.mjs NEW_OUTPUT_DIRECTORY [--require-star]',
  );
  await run(Deno.args[0], Deno.args[1] === '--require-star');
} catch (error) {
  console.error(
    error instanceof FixtureError ? error.message : 'Spaces scenario failed',
  );
  Deno.exit(1);
}
