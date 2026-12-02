const enc = new TextEncoder();

async function sha256Hex(data) {
  const digest = await crypto.subtle.digest('SHA-256', typeof data === 'string' ? enc.encode(data) : data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmac(key, data) {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    typeof key === 'string' ? enc.encode(key) : key,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, enc.encode(data)));
}

function hex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function createBucket(endpoint, bucket, region, accessKey, secretKey) {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const host = new URL(endpoint).host;
  const payloadHash = await sha256Hex('');
  const canonicalHeaders = `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`;
  const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';
  const canonicalRequest = `PUT\n/${bucket}\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
  const scope = `${dateStamp}/${region}/s3/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${await sha256Hex(canonicalRequest)}`;
  const kDate = await hmac(`AWS4${secretKey}`, dateStamp);
  const kRegion = await hmac(kDate, region);
  const kService = await hmac(kRegion, 's3');
  const kSigning = await hmac(kService, 'aws4_request');
  const signature = hex(await hmac(kSigning, stringToSign));
  const authorization = `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const response = await fetch(`${endpoint}/${bucket}`, {
    method: 'PUT',
    headers: {
      Host: host,
      'x-amz-content-sha256': payloadHash,
      'x-amz-date': amzDate,
      Authorization: authorization,
    },
  });
  if (!response.ok && response.status !== 409) {
    throw new Error(`CreateBucket failed: HTTP ${response.status} ${await response.text()}`);
  }
  await response.body?.cancel();
}

const profile = JSON.parse(await Deno.readTextFile('/fixture/profile.json'));
const accessKey = (await Deno.readTextFile('/fixture/access_key')).trim();
const secretKey = (await Deno.readTextFile('/fixture/secret_key')).trim();
await createBucket(profile.endpoint, profile.bucket, profile.region, accessKey, secretKey);

const child = new Deno.Command('/keytog-s3', {
  args: ['--ignored', '--exact', 'live_s3_probe', '--nocapture'],
  env: { KEYTOG_TEST_S3_CONFIG_FILE: '/fixture/profile.json' },
  stdout: 'inherit',
  stderr: 'inherit',
});
const status = await child.spawn().status;
if (!status.success) {
  Deno.exit(status.code || 1);
}
