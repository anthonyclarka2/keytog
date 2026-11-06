#!/usr/bin/env node
// Known-answer vectors for keytog's Town record and signature formats.
//
// Record CIDs come from the independent reference implementation,
// `@atproto/lex-json` and `@atproto/lex-cbor` 0.1.7, in strict mode. The
// signature vector uses Node's P-256 implementation with a fixed RFC 6979
// A.2.5 private scalar, `dsaEncoding: 'ieee-p1363'`, and a low-S normalization.
// No keytog Rust code is used.
//
// Install the reference packages in a temporary directory, then point
// LEX_NODE_MODULES at its node_modules:
//
//   npm install @atproto/lex-json@0.1.7 @atproto/lex-cbor@0.1.7 multiformats@13.4.2
//   LEX_NODE_MODULES=/tmp/keytog-lex/node_modules \
//     node scripts/town_vectors.mjs > crates/keytog-core/tests/vectors/town_vectors.json
//
// Exit codes:
//   0  vectors written to stdout
//   1  usage error (LEX_NODE_MODULES unset)
//   2  reference packages failed to load

import crypto from 'node:crypto';

const modules = process.env.LEX_NODE_MODULES;
if (!modules) {
  console.error('LEX_NODE_MODULES is unset; point it at a node_modules directory');
  process.exit(1);
}

let jsonToLex;
let cidForLex;
let base58btc;
try {
  ({ jsonToLex } = await import(`${modules}/@atproto/lex-json/dist/index.js`));
  ({ cidForLex } = await import(`${modules}/@atproto/lex-cbor/dist/index.js`));
  ({ base58btc } = await import(`${modules}/multiformats/dist/src/bases/base58.js`));
} catch (error) {
  console.error(`failed to load reference packages: ${error.message}`);
  process.exit(2);
}

const REPOSITORY = 'did:plc:abcdefghijklmnopqrstuvwx';
const OTHER_REPOSITORY = 'did:plc:zyxwvutsrqponmlkjihgfedc';
const VAULT = '0192f03a-7c8b-7000-8000-112233445566';
const CREATED = '2026-11-03T12:00:00.000Z';
const TAK_ISSUED = '2026-11-03T12:00:00.000Z';
const PUBLISHER_ISSUED = '2026-11-03T12:00:01.000Z';
const NOT_BEFORE = 1793000000;
const NOT_AFTER = 1795000000;
const ANCHORED_AT = 1793707300;

// RFC 6979 A.2.5 P-256 private scalar.
const TAK_PRIVATE_HEX =
  'c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721';
const PUBLISHER_PRIVATE_HEX =
  '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';

const P256_ORDER =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function b64url(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

function keyInfo(privateHex) {
  const d = Buffer.from(privateHex, 'hex');
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(d);
  const uncompressed = ecdh.getPublicKey();
  const x = uncompressed.subarray(1, 33);
  const y = uncompressed.subarray(33);
  const prefix = (y[31] & 1) === 0 ? 0x02 : 0x03;
  const compressed = Buffer.concat([Buffer.from([prefix]), x]);
  const jwk = {
    kty: 'EC',
    crv: 'P-256',
    x: b64url(x),
    y: b64url(y),
    d: b64url(d),
  };
  const privateKey = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
  const codec = Buffer.from([0x80, 0x24]); // unsigned-varint 0x1200
  const didKey = `did:key:${base58btc.encode(Buffer.concat([codec, compressed]))}`;
  return { compressed, didKey, privateKey };
}

function formatTimestamp(unixSeconds) {
  return new Date(unixSeconds * 1000).toISOString();
}

function normalizeLowS(signature) {
  const s = BigInt(`0x${signature.subarray(32).toString('hex')}`);
  if (s <= P256_ORDER / 2n) {
    return signature;
  }
  const normalized = P256_ORDER - s;
  const out = Buffer.from(signature);
  out.write(normalized.toString(16).padStart(64, '0'), 32, 'hex');
  return out;
}

function signCid(key, cid) {
  const signature = crypto.sign('sha256', Buffer.from(cid.bytes), {
    key: key.privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return normalizeLowS(signature);
}

function metadata(key, issuedAt) {
  return { $type: 'dev.keytog.signature', key: key.didKey, issuedAt };
}

async function contentCid(record, meta, repository) {
  const stripped = { ...record };
  delete stripped.signatures;
  stripped.$sig = { ...meta, repository };
  return cidForLex(jsonToLex(stripped, { strict: true }));
}

async function recordCid(record) {
  return cidForLex(jsonToLex(record, { strict: true }));
}

async function signRecord(record, key, issuedAt, repository) {
  const meta = metadata(key, issuedAt);
  const content = await contentCid(record, meta, repository);
  const signature = signCid(key, content);
  record.signatures.push({
    $type: 'dev.keytog.signature',
    key: key.didKey,
    issuedAt,
    cid: content.toString(),
    signature: { $bytes: signature.toString('base64') },
  });
  return { content, signature };
}

const tak = keyInfo(TAK_PRIVATE_HEX);
const publisher = keyInfo(PUBLISHER_PRIVATE_HEX);

const delegation = {
  $type: 'dev.keytog.publisherDelegation',
  vaultId: VAULT,
  key: publisher.didKey,
  scope: 'town.write',
  notBefore: NOT_BEFORE,
  notAfter: NOT_AFTER,
  signatures: [],
};
await signRecord(delegation, tak, formatTimestamp(NOT_BEFORE), REPOSITORY);
const delegationCid = await recordCid(delegation);

const manifest = {
  $type: 'dev.keytog.manifest',
  vaultId: VAULT,
  zone: 'town',
  manifestSeq: 1,
  tak: {
    key: tak.didKey,
    publicKey: { $bytes: tak.compressed.toString('base64') },
  },
  publisherDelegations: [delegation],
  createdAt: CREATED,
  signatures: [],
};
await signRecord(manifest, tak, TAK_ISSUED, REPOSITORY);
const manifestCid = await recordCid(manifest);

const entry1 = {
  $type: 'dev.keytog.entry',
  vaultId: VAULT,
  zone: 'town',
  rkey: '000000000001',
  seq: 1,
  prev: null,
  payload: { $type: 'dev.keytog.note', text: 'hello town' },
  createdAt: CREATED,
  signatures: [],
};
const entry1Tak = await signRecord(entry1, tak, TAK_ISSUED, REPOSITORY);
await signRecord(entry1, publisher, PUBLISHER_ISSUED, REPOSITORY);
const entry1Cid = await recordCid(entry1);

const entry2 = {
  $type: 'dev.keytog.entry',
  vaultId: VAULT,
  zone: 'town',
  rkey: '000000000002',
  seq: 2,
  prev: entry1Cid.toString(),
  payload: { $type: 'dev.keytog.note', text: 'second entry' },
  createdAt: CREATED,
  signatures: [],
};
await signRecord(entry2, publisher, PUBLISHER_ISSUED, REPOSITORY);
const entry2Cid = await recordCid(entry2);

const genesisHead = {
  $type: 'dev.keytog.townHead',
  vaultId: VAULT,
  zone: 'town',
  manifestCid: manifestCid.toString(),
  manifestSeq: 1,
  entryHead: null,
  entrySeq: 0,
  createdAt: CREATED,
  signatures: [],
};
await signRecord(genesisHead, tak, TAK_ISSUED, REPOSITORY);
await recordCid(genesisHead);

const head = {
  $type: 'dev.keytog.townHead',
  vaultId: VAULT,
  zone: 'town',
  manifestCid: manifestCid.toString(),
  manifestSeq: 1,
  entryHead: entry2Cid.toString(),
  entrySeq: 2,
  createdAt: CREATED,
  signatures: [],
};
await signRecord(head, publisher, PUBLISHER_ISSUED, REPOSITORY);
await recordCid(head);

const anchor = {
  $type: 'dev.keytog.anchor',
  vaultId: VAULT,
  manifestCid: manifestCid.toString(),
  manifestSeq: 1,
  entryHead: entry2Cid.toString(),
  entrySeq: 2,
  anchoredAt: ANCHORED_AT,
  signatures: [],
};
await signRecord(anchor, tak, formatTimestamp(ANCHORED_AT), REPOSITORY);
await recordCid(anchor);

const genesisAnchor = {
  $type: 'dev.keytog.anchor',
  vaultId: VAULT,
  manifestCid: manifestCid.toString(),
  manifestSeq: 1,
  entryHead: null,
  entrySeq: 0,
  anchoredAt: ANCHORED_AT,
  signatures: [],
};
await signRecord(genesisAnchor, tak, formatTimestamp(ANCHORED_AT), REPOSITORY);
await recordCid(genesisAnchor);

const records = [
  ['delegation', delegation],
  ['manifest', manifest],
  ['entry-genesis', entry1],
  ['entry-chained', entry2],
  ['town-head-genesis', genesisHead],
  ['town-head', head],
  ['anchor-genesis', genesisAnchor],
  ['anchor', anchor],
];

const vectorRecords = [];
for (const [name, record] of records) {
  const contentCids = [];
  const otherRepositoryContentCids = [];
  for (const signature of record.signatures) {
    const meta = {
      $type: signature.$type,
      key: signature.key,
      issuedAt: signature.issuedAt,
    };
    contentCids.push({
      key: signature.key,
      issuedAt: signature.issuedAt,
      cid: (await contentCid(record, meta, REPOSITORY)).toString(),
    });
    otherRepositoryContentCids.push({
      key: signature.key,
      issuedAt: signature.issuedAt,
      cid: (await contentCid(record, meta, OTHER_REPOSITORY)).toString(),
    });
  }
  vectorRecords.push({
    name,
    record,
    recordCid: (await recordCid(record)).toString(),
    contentCids,
    otherRepositoryContentCids,
  });
}

const signatureVector = {
  name: 'entry-genesis-tak-signature',
  repository: REPOSITORY,
  privateKeyHex: TAK_PRIVATE_HEX,
  publicKeyCompressedHex: tak.compressed.toString('hex'),
  didKey: tak.didKey,
  record: entry1,
  metadata: {
    $type: 'dev.keytog.signature',
    key: tak.didKey,
    issuedAt: TAK_ISSUED,
  },
  contentCid: entry1Tak.content.toString(),
  signatureBase64: entry1Tak.signature.toString('base64'),
  signatureHex: entry1Tak.signature.toString('hex'),
};

console.log(
  JSON.stringify(
    {
      note:
        'Generated by scripts/town_vectors.mjs with @atproto/lex-json 0.1.7, ' +
        '@atproto/lex-cbor 0.1.7, and multiformats 13.4.2. recordCid = ' +
        'cidForLex(jsonToLex(record, {strict:true})); contentCids strip signatures ' +
        'and add $sig with metadata plus repository, matching attest::content_cid. ' +
        'The signature vector is ECDSA P-256 SHA-256 over the content-CID bytes ' +
        'using Node crypto (dsaEncoding ieee-p1363), normalized to low-S with ' +
        'n - s when s > n/2. The key is the RFC 6979 A.2.5 private scalar. ' +
        'No keytog code was used.',
      reference: {
        lexJson: '0.1.7',
        lexCbor: '0.1.7',
        multiformats: '13.4.2',
        node: process.version,
      },
      repository: REPOSITORY,
      otherRepository: OTHER_REPOSITORY,
      vaultId: VAULT,
      delegationRecordCid: delegationCid.toString(),
      manifestRecordCid: manifestCid.toString(),
      entryGenesisRecordCid: entry1Cid.toString(),
      entryChainedRecordCid: entry2Cid.toString(),
      records: vectorRecords,
      signatureVector,
    },
    null,
    2,
  ),
);
