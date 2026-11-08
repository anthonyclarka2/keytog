#!/usr/bin/env node
// Known-answer vectors for keytog's Castle record, signature, and AAD formats.
//
// Record CIDs come from the independent reference implementation,
// `@atproto/lex-json` and `@atproto/lex-cbor` 0.1.7, in strict mode. Signatures
// use Node's P-256 implementation with fixed private scalars, `dsaEncoding:
// 'ieee-p1363'`, and low-S normalization. The XWing public key is the checked-in
// HPKE test vector. No keytog Rust code is used.
//
// Install the reference packages in a temporary directory, then point
// LEX_NODE_MODULES at its node_modules:
//
//   npm install @atproto/lex-json@0.1.7 @atproto/lex-cbor@0.1.7 multiformats@13.4.2
//   LEX_NODE_MODULES=/tmp/keytog-lex/node_modules \
//     node scripts/castle_vectors.mjs > crates/keytog-core/tests/vectors/castle_vectors.json
//
// Exit codes:
//   0  vectors written to stdout
//   1  usage error (LEX_NODE_MODULES unset)
//   2  reference packages failed to load

import crypto from 'node:crypto';
import fs from 'node:fs';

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
const RAW_CID = 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku';

// RFC 6979 A.2.5 P-256 private scalar, plus fixed device scalars.
const TAK_PRIVATE_HEX =
  'c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721';
const DEVICE_PRIVATE_HEX = '11'.repeat(32);
const P256_ORDER =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

const hpke = JSON.parse(
  fs.readFileSync(
    new URL('../crates/keytog-core/tests/vectors/hpke_xwing_chacha.json', import.meta.url),
  ),
);
const XWING_PUBLIC = Buffer.from(hpke.pkRm, 'hex');

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';

function base32(bytes) {
  let value = 0;
  let bits = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32[(value << (5 - bits)) & 31];
  }
  return out;
}

function castleId(byte) {
  return Buffer.alloc(16, byte);
}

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

function bytes(value) {
  return { $bytes: Buffer.from(value).toString('base64') };
}

async function recordCid(record) {
  return cidForLex(jsonToLex(record, { strict: true }));
}

async function castleContentCid(record, key, repository) {
  const stripped = { ...record };
  delete stripped.signatures;
  stripped.$sig = {
    $type: 'dev.keytog.castleSignature',
    key: key.didKey,
    repository,
  };
  return cidForLex(jsonToLex(stripped, { strict: true }));
}

async function signCastle(record, key, repository, times = 1) {
  const cid = await castleContentCid(record, key, repository);
  for (let index = 0; index < times; index += 1) {
    record.signatures.push({
      $type: 'dev.keytog.castleSignature',
      key: key.didKey,
      cid: cid.toString(),
      signature: bytes(signCid(key, cid)),
    });
  }
  return cid;
}

function u64(value) {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(BigInt(value));
  return buffer;
}

function aad(label, parts) {
  return Buffer.concat([Buffer.from(`${label}\0`, 'ascii'), ...parts]);
}

function vaultBytes(text) {
  return Buffer.from(text.replaceAll('-', ''), 'hex');
}

const tak = keyInfo(TAK_PRIVATE_HEX);
const device = keyInfo(DEVICE_PRIVATE_HEX);
const memberId = castleId(1);
const pukId = castleId(2);
const deviceId = castleId(3);
const nextPukId = castleId(4);
const nextDeviceId = castleId(5);
const objectId = castleId(0x77);
const rkey = (byte) => base32(castleId(byte));

const head = {
  $type: 'dev.keytog.castleHead',
  vaultId: VAULT,
  zone: 'castle',
  headSeq: 1,
  prev: null,
  epoch: 1,
  principalMemberId: base32(memberId),
  members: [
    {
      memberId: base32(memberId),
      pukId: base32(pukId),
      pukKey: bytes(XWING_PUBLIC),
      pukGeneration: 1,
      addedAtSeq: 1,
      removedAtSeq: null,
    },
  ],
  devices: [
    {
      deviceId: base32(deviceId),
      memberId: base32(memberId),
      signingKey: device.didKey,
      wrapKey: bytes(XWING_PUBLIC),
      addedAtSeq: 1,
      removedAtSeq: null,
    },
  ],
  signatures: [],
};
await signCastle(head, tak, REPOSITORY);

const cenvelope = {
  $type: 'dev.keytog.cenvelope',
  vaultId: VAULT,
  zone: 'castle',
  rkey: rkey(0xa0),
  epoch: 1,
  memberId: base32(memberId),
  pukId: base32(pukId),
  pukGeneration: 1,
  wrapped: bytes(Buffer.alloc(1168, 0x5a)),
  senderDeviceId: base32(deviceId),
  senderHeadSeq: 1,
  signatures: [],
};
await signCastle(cenvelope, device, REPOSITORY);

const deviceEnvelope = {
  $type: 'dev.keytog.deviceEnvelope',
  vaultId: VAULT,
  zone: 'castle',
  rkey: rkey(0xa1),
  memberId: base32(memberId),
  deviceId: base32(deviceId),
  pukId: base32(pukId),
  pukGeneration: 1,
  wrapped: bytes(Buffer.alloc(1168, 0x5b)),
  senderDeviceId: base32(deviceId),
  senderHeadSeq: 1,
  signatures: [],
};
await signCastle(deviceEnvelope, device, REPOSITORY);

const pukRotation = {
  $type: 'dev.keytog.pukRotation',
  vaultId: VAULT,
  zone: 'castle',
  rkey: rkey(0xa2),
  memberId: base32(memberId),
  fromPukId: base32(pukId),
  toPukId: base32(nextPukId),
  toPukKey: bytes(XWING_PUBLIC),
  generation: 2,
  wrappedPrevious: bytes(Buffer.alloc(1168, 0x5c)),
  headSeq: 3,
  signatures: [],
};
await signCastle(pukRotation, tak, REPOSITORY);

const epochLink = {
  $type: 'dev.keytog.castleEpochLink',
  vaultId: VAULT,
  zone: 'castle',
  rkey: rkey(0xa3),
  fromEpoch: 1,
  toEpoch: 2,
  wrappedPrevious: bytes(Buffer.alloc(72, 0x5d)),
  senderDeviceId: base32(deviceId),
  senderHeadSeq: 3,
  signatures: [],
};
await signCastle(epochLink, device, REPOSITORY);

const citem = {
  $type: 'dev.keytog.citem',
  vaultId: VAULT,
  zone: 'castle',
  rkey: rkey(0xa4),
  objectId: base32(objectId),
  epoch: 1,
  blobs: [
    {
      $type: 'blob',
      ref: { $link: RAW_CID },
      mimeType: 'application/octet-stream',
      size: 1048576,
    },
  ],
  wrappedDek: bytes(Buffer.alloc(72, 0x5e)),
  senderDeviceId: base32(deviceId),
  senderHeadSeq: 1,
  signatures: [],
};
await signCastle(citem, device, REPOSITORY, 2);

const grant = {
  $type: 'dev.keytog.grant',
  vaultId: VAULT,
  zone: 'castle',
  rkey: rkey(0xa5),
  objectId: base32(objectId),
  epoch: 1,
  memberId: base32(memberId),
  pukId: base32(pukId),
  pukGeneration: 1,
  wrappedDek: bytes(Buffer.alloc(1168, 0x5f)),
  senderDeviceId: base32(deviceId),
  senderHeadSeq: 1,
  signatures: [],
};
await signCastle(grant, device, REPOSITORY);

const records = [
  ['castle-head', head],
  ['cenvelope', cenvelope],
  ['device-envelope', deviceEnvelope],
  ['puk-rotation', pukRotation],
  ['castle-epoch-link', epochLink],
  ['citem', citem],
  ['grant', grant],
];

const vectorRecords = [];
for (const [name, record] of records) {
  const contentCids = [];
  const otherRepositoryContentCids = [];
  for (const signature of record.signatures) {
    contentCids.push({
      key: signature.key,
      cid: (
        await castleContentCid(record, { didKey: signature.key }, REPOSITORY)
      ).toString(),
    });
    otherRepositoryContentCids.push({
      key: signature.key,
      cid: (
        await castleContentCid(record, { didKey: signature.key }, OTHER_REPOSITORY)
      ).toString(),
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

const vault = vaultBytes(VAULT);
const ids = {
  memberId: { base32: base32(memberId), hex: memberId.toString('hex') },
  deviceId: { base32: base32(deviceId), hex: deviceId.toString('hex') },
  pukId: { base32: base32(pukId), hex: pukId.toString('hex') },
  objectId: { base32: base32(objectId), hex: objectId.toString('hex') },
  nextPukId: { base32: base32(nextPukId), hex: nextPukId.toString('hex') },
  nextDeviceId: { base32: base32(nextDeviceId), hex: nextDeviceId.toString('hex') },
};

const aadVectors = {
  epoch: 3,
  fromEpoch: 2,
  toEpoch: 3,
  pukGeneration: 2,
  senderHeadSeq: 7,
  rotationHeadSeq: 8,
  cenvelope: aad('keytog/v1/castle/cenvelope', [
    vault,
    Buffer.from([1]),
    u64(3),
    memberId,
    pukId,
    u64(2),
    deviceId,
    u64(7),
  ]).toString('hex'),
  deviceEnvelope: aad('keytog/v1/castle/device-envelope', [
    vault,
    Buffer.from([1]),
    memberId,
    deviceId,
    pukId,
    u64(2),
    deviceId,
    u64(7),
  ]).toString('hex'),
  pukRotation: aad('keytog/v1/castle/puk-rotation', [
    vault,
    Buffer.from([1]),
    memberId,
    pukId,
    nextPukId,
    u64(2),
    u64(8),
  ]).toString('hex'),
  epochLink: aad('keytog/v1/castle/epoch-link', [
    vault,
    Buffer.from([1]),
    u64(2),
    u64(3),
    deviceId,
    u64(7),
  ]).toString('hex'),
  grant: aad('keytog/v1/castle/grant', [
    vault,
    Buffer.from([1]),
    objectId,
    u64(3),
    memberId,
    pukId,
    u64(2),
    deviceId,
    u64(7),
  ]).toString('hex'),
  castleDek: aad('keytog/v1/castle/dek-wrap', [
    vault,
    Buffer.from([1]),
    u64(3),
    objectId,
  ]).toString('hex'),
};

console.log(
  JSON.stringify(
    {
      note:
        'Generated by scripts/castle_vectors.mjs with @atproto/lex-json 0.1.7, ' +
        '@atproto/lex-cbor 0.1.7, and multiformats 13.4.2. recordCid = ' +
        'cidForLex(jsonToLex(record, {strict:true})); contentCids strip signatures ' +
        'and add $sig with Castle metadata plus repository. Signatures use ECDSA ' +
        'P-256 SHA-256 over the content-CID bytes with dsaEncoding ieee-p1363, ' +
        'normalized to low-S. Records are independent CID samples, not one ' +
        'mutually consistent Castle chain. The XWing public key comes from the ' +
        'checked-in HPKE vector. No keytog code was used.',
      reference: {
        lexJson: '0.1.7',
        lexCbor: '0.1.7',
        multiformats: '13.4.2',
        node: process.version,
      },
      repository: REPOSITORY,
      otherRepository: OTHER_REPOSITORY,
      vaultId: VAULT,
      takDidKey: tak.didKey,
      deviceDidKey: device.didKey,
      devicePrivateKeyHex: DEVICE_PRIVATE_HEX,
      ids,
      records: vectorRecords,
      aad: aadVectors,
    },
    null,
    2,
  ),
);
