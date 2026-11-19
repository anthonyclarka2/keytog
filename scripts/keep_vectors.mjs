#!/usr/bin/env node
// Known-answer vectors for keytog's Keep record, signature, AAD, and object-ID
// formats.
//
// Record CIDs come from the independent reference implementation,
// `@atproto/lex-json` and `@atproto/lex-cbor` 0.1.7, in strict mode. Signatures
// use Node's P-256 implementation with fixed private scalars,
// `dsaEncoding: 'ieee-p1363'`, and low-S normalization. The XWing public key is
// the checked-in HPKE test vector. No keytog Rust code is used.
//
// Install the reference packages in a temporary directory, then point
// LEX_NODE_MODULES at its node_modules:
//
//   npm install @atproto/lex-json@0.1.7 @atproto/lex-cbor@0.1.7 multiformats@13.4.2
//   LEX_NODE_MODULES=/tmp/keytog-lex/node_modules \
//     node scripts/keep_vectors.mjs > crates/keytog-core/tests/vectors/keep_vectors.json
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
const PRINCIPAL_PRIVATE_HEX =
  'c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721';
const SECOND_PRIVATE_HEX = '22'.repeat(32);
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

function keepId(byte) {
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

async function keepContentCid(record, key, repository) {
  const stripped = { ...record };
  delete stripped.signatures;
  stripped.$sig = {
    $type: 'dev.keytog.keepSignature',
    key: key.didKey,
    repository,
  };
  return cidForLex(jsonToLex(stripped, { strict: true }));
}

async function signKeep(record, key, repository, times = 1) {
  const cid = await keepContentCid(record, key, repository);
  for (let index = 0; index < times; index += 1) {
    record.signatures.push({
      $type: 'dev.keytog.keepSignature',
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

const principal = keyInfo(PRINCIPAL_PRIVATE_HEX);
const second = keyInfo(SECOND_PRIVATE_HEX);
const principalDeviceId = keepId(3);
const secondDeviceId = keepId(4);
const recipientDeviceId = keepId(0x22);
const objectId = keepId(0x77);
const nextObjectId = keepId(0x78);
const rkey = (byte) => base32(keepId(byte));

const PREV = (
  await recordCid({ $type: 'dev.keytog.keepHead', sample: 'previous head' })
).toString();

const head = {
  $type: 'dev.keytog.keepHead',
  vaultId: VAULT,
  zone: 'keep',
  headSeq: 7,
  prev: PREV,
  epoch: 3,
  pkRecovery: bytes(XWING_PUBLIC),
  devices: [
    {
      deviceId: base32(principalDeviceId),
      signingKey: principal.didKey,
      wrapKey: bytes(XWING_PUBLIC),
      addedAtSeq: 1,
      removedAtSeq: null,
    },
    {
      deviceId: base32(secondDeviceId),
      signingKey: second.didKey,
      wrapKey: bytes(XWING_PUBLIC),
      addedAtSeq: 2,
      removedAtSeq: null,
    },
  ],
  signatures: [],
};
await signKeep(head, principal, REPOSITORY);

const deviceEnvelope = {
  $type: 'dev.keytog.kenvelope',
  vaultId: VAULT,
  zone: 'keep',
  rkey: rkey(0xa0),
  epoch: 3,
  deviceId: base32(recipientDeviceId),
  wrapped: bytes(Buffer.alloc(1168, 0x5a)),
  senderDeviceId: base32(principalDeviceId),
  senderHeadSeq: 7,
  signatures: [],
};
await signKeep(deviceEnvelope, principal, REPOSITORY);

const recoveryEnvelope = {
  $type: 'dev.keytog.kenvelope',
  vaultId: VAULT,
  zone: 'keep',
  rkey: rkey(0xa1),
  epoch: 3,
  deviceId: null,
  wrapped: bytes(Buffer.alloc(1168, 0x5b)),
  senderDeviceId: base32(principalDeviceId),
  senderHeadSeq: 7,
  signatures: [],
};
await signKeep(recoveryEnvelope, principal, REPOSITORY);

const epochLink = {
  $type: 'dev.keytog.keepEpochLink',
  vaultId: VAULT,
  zone: 'keep',
  rkey: rkey(0xa2),
  fromEpoch: 2,
  toEpoch: 3,
  wrappedPrevious: bytes(Buffer.alloc(72, 0x5c)),
  senderDeviceId: base32(principalDeviceId),
  senderHeadSeq: 7,
  signatures: [],
};
await signKeep(epochLink, principal, REPOSITORY);

const kitem = {
  $type: 'dev.keytog.kitem',
  vaultId: VAULT,
  zone: 'keep',
  rkey: rkey(0xa3),
  objectId: base32(objectId),
  epoch: 3,
  blobs: [
    {
      $type: 'blob',
      ref: { $link: RAW_CID },
      mimeType: 'application/octet-stream',
      size: 1048576,
    },
  ],
  wrappedDek: bytes(Buffer.alloc(72, 0x5d)),
  senderDeviceId: base32(principalDeviceId),
  senderHeadSeq: 7,
  signatures: [],
};
await signKeep(kitem, principal, REPOSITORY, 2);

const index = {
  $type: 'dev.keytog.keepIndex',
  vaultId: VAULT,
  zone: 'keep',
  indexSeq: 12,
  epoch: 3,
  blobs: [
    {
      $type: 'blob',
      ref: { $link: RAW_CID },
      mimeType: 'application/octet-stream',
      size: 1048576,
    },
  ],
  wrappedDek: bytes(Buffer.alloc(72, 0x5e)),
  senderDeviceId: base32(principalDeviceId),
  senderHeadSeq: 7,
  signatures: [],
};
await signKeep(index, principal, REPOSITORY);

const records = [
  ['keep-head', head],
  ['kenvelope-device', deviceEnvelope],
  ['kenvelope-recovery', recoveryEnvelope],
  ['keep-epoch-link', epochLink],
  ['kitem', kitem],
  ['keep-index', index],
];

const vectorRecords = [];
for (const [name, record] of records) {
  const contentCids = [];
  const otherRepositoryContentCids = [];
  for (const signature of record.signatures) {
    contentCids.push({
      key: signature.key,
      cid: (
        await keepContentCid(record, { didKey: signature.key }, REPOSITORY)
      ).toString(),
    });
    otherRepositoryContentCids.push({
      key: signature.key,
      cid: (
        await keepContentCid(record, { didKey: signature.key }, OTHER_REPOSITORY)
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
  principalDeviceId: {
    base32: base32(principalDeviceId),
    hex: principalDeviceId.toString('hex'),
  },
  secondDeviceId: {
    base32: base32(secondDeviceId),
    hex: secondDeviceId.toString('hex'),
  },
  recipientDeviceId: {
    base32: base32(recipientDeviceId),
    hex: recipientDeviceId.toString('hex'),
  },
  objectId: { base32: base32(objectId), hex: objectId.toString('hex') },
  nextObjectId: {
    base32: base32(nextObjectId),
    hex: nextObjectId.toString('hex'),
  },
};

const aadVectors = {
  epoch: 3,
  fromEpoch: 2,
  toEpoch: 3,
  senderHeadSeq: 7,
  indexSeq: 12,
  kenvelope: aad('keytog/v1/keep/kenvelope', [
    vault,
    Buffer.from([2]),
    u64(3),
    recipientDeviceId,
    keepId(0x44),
    u64(7),
  ]).toString('hex'),
  kenvelopeRecovery: aad('keytog/v1/keep/kenvelope-recovery', [
    vault,
    Buffer.from([2]),
    u64(3),
    keepId(0x44),
    u64(7),
  ]).toString('hex'),
  epochLink: aad('keytog/v1/keep/epoch-link', [
    vault,
    Buffer.from([2]),
    u64(2),
    u64(3),
    keepId(0x44),
    u64(7),
  ]).toString('hex'),
  dek: aad('keytog/v1/keep/dek-wrap', [
    vault,
    Buffer.from([2]),
    u64(3),
    objectId,
  ]).toString('hex'),
  index: aad('keytog/v1/keep/index-dek-wrap', [
    vault,
    Buffer.from([2]),
    u64(3),
    u64(12),
  ]).toString('hex'),
  indexObjectId: Buffer.concat([Buffer.from('keepidx1', 'ascii'), u64(12)]).toString(
    'hex',
  ),
};

console.log(
  JSON.stringify(
    {
      note:
        'Generated by scripts/keep_vectors.mjs with @atproto/lex-json 0.1.7, ' +
        '@atproto/lex-cbor 0.1.7, and multiformats 13.4.2. recordCid = ' +
        'cidForLex(jsonToLex(record, {strict:true})); contentCids strip signatures ' +
        'and add $sig with Keep metadata plus repository. Signatures use ECDSA ' +
        'P-256 SHA-256 over the content-CID bytes with dsaEncoding ieee-p1363, ' +
        'normalized to low-S. Records are independent CID samples, not one ' +
        'mutually consistent Keep chain. The XWing public key comes from the ' +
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
      principalDeviceDidKey: principal.didKey,
      secondDeviceDidKey: second.didKey,
      ids,
      records: vectorRecords,
      aad: aadVectors,
    },
    null,
    2,
  ),
);
