/**
 * Remote signers (AWS KMS, Turnkey): the key never sits in Holdfast. Tested against fake services
 * that behave like the real APIs (request formats, authentication, DER signatures, high-s values,
 * missing recovery ids, error bodies), with a real secp256k1 key on the fake side.
 */
import { createECDH, createPublicKey, ECDH, verify as cryptoVerify } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { hashMessage, hashTypedData, keccak256, recoverAddress, recoverTransactionAddress, recoverTypedDataAddress, type Address, type Hex } from 'viem';
import { sign } from 'viem/accounts';
import { parsePolicyConfig } from '../src/engine/config.js';
import type { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { AwsKmsSigner, signingKey, signV4 } from '../src/signer/aws.js';
import { loadAgentSigners, verifyAgentSigners } from '../src/signer/load.js';
import { addressFromPublicKey, canonicalSignature, parseDerSignature, PROBE_DIGEST, remoteAgentSigner, RemoteSignerError, SECP256K1_N } from '../src/signer/remote.js';
import { loadSigner, SignerConfigError } from '../src/signer/signer.js';
import { TurnkeySigner, turnkeyKey, turnkeyStamp } from '../src/signer/turnkey.js';
import { AGENT, buildStack, KEY, policy, SMALL, TREASURY, USDC } from './helpers/stack.js';

const OTHER_KEY: Hex = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';
const CREDS = { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' };
const TK_API_KEY = '487f361ddfd73440e707f4daa6775b376859e8a3c9f29b3bb694a12927c0213c';
const queues: ApprovalQueue[] = [];
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});

// ── DER helpers for the fake services ──
const derInt = (n: bigint): Buffer => {
  let h = n.toString(16);
  if (h.length % 2) h = `0${h}`;
  let b = Buffer.from(h, 'hex');
  if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return Buffer.concat([Buffer.from([0x02, b.length]), b]);
};
const derSig = (r: bigint, s: bigint): Buffer => {
  const body = Buffer.concat([derInt(r), derInt(s)]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
};
const uncompressed = (pk: Hex): Buffer => {
  const ecdh = createECDH('secp256k1');
  ecdh.setPrivateKey(Buffer.from(pk.slice(2), 'hex'));
  return ecdh.getPublicKey();
};
const spki = (pk: Hex): Buffer => Buffer.concat([Buffer.from('3056301006072a8648ce3d020106052b8104000a034200', 'hex'), uncompressed(pk)]);

/** A fake AWS KMS: checks SigV4 headers and signs digests with `key`, sometimes returning high-s. */
function fakeKms(key: Hex, opts: { keySpec?: string; fail?: { status: number; type: string; message: string }; highS?: boolean } = {}) {
  const calls: { target: string; body: Record<string, unknown>; headers: Headers }[] = [];
  let n = 0;
  const fetchFn = (async (_input: string | URL | Request, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    const body = JSON.parse(String(init.body)) as Record<string, unknown>;
    const target = String(headers.get('x-amz-target')).replace('TrentService.', '');
    calls.push({ target, body, headers });
    if (opts.fail) return Response.json({ __type: `com.amazonaws.kms#${opts.fail.type}`, message: opts.fail.message }, { status: opts.fail.status });
    if (headers.get('content-type') !== 'application/x-amz-json-1.1') return Response.json({ __type: 'BadRequest' }, { status: 400 });
    if (!/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE\/\d{8}\/eu-west-2\/kms\/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature=[0-9a-f]{64}$/.test(String(headers.get('authorization')))) {
      return Response.json({ __type: 'InvalidSignatureException', message: 'bad auth' }, { status: 400 });
    }
    if (target === 'GetPublicKey') {
      return Response.json({ KeyId: body.KeyId, KeySpec: opts.keySpec ?? 'ECC_SECG_P256K1', KeyUsage: 'SIGN_VERIFY', PublicKey: spki(key).toString('base64') });
    }
    if (body.MessageType !== 'DIGEST' || body.SigningAlgorithm !== 'ECDSA_SHA_256') return Response.json({ __type: 'ValidationException' }, { status: 400 });
    const digest = `0x${Buffer.from(String(body.Message), 'base64').toString('hex')}` as Hex;
    const sig = await sign({ hash: digest, privateKey: key });
    let s = BigInt(sig.s);
    if (opts.highS !== false && n++ % 2 === 0) s = SECP256K1_N - s; // KMS returns high-s about half the time
    return Response.json({ KeyId: body.KeyId, Signature: derSig(BigInt(sig.r), s).toString('base64'), SigningAlgorithm: 'ECDSA_SHA_256' });
  }) as typeof fetch;
  return { calls, fetch: fetchFn };
}

/** A fake Turnkey: verifies the X-Stamp over the exact body and signs with `key`. */
function fakeTurnkey(key: Hex, opts: { status?: string; nested?: boolean; v?: 'none' | '27' } = {}) {
  const calls: { body: Record<string, unknown>; stampOk: boolean }[] = [];
  const fetchFn = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = new URL(String(input));
    const headers = new Headers(init.headers);
    const raw = String(init.body);
    const stamp = JSON.parse(Buffer.from(String(headers.get('x-stamp')).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')) as Record<string, string>;
    const full = Buffer.from(ECDH.convertKey(stamp.publicKey!, 'prime256v1', 'hex', 'hex', 'uncompressed') as string, 'hex');
    const jwk = { kty: 'EC', crv: 'P-256', x: full.subarray(1, 33).toString('base64url'), y: full.subarray(33, 65).toString('base64url') };
    const stampOk =
      stamp.scheme === 'SIGNATURE_SCHEME_TK_API_P256' &&
      cryptoVerify('sha256', Buffer.from(raw, 'utf8'), { key: createPublicKey({ key: jwk, format: 'jwk' }), dsaEncoding: 'der' }, Buffer.from(stamp.signature!, 'hex'));
    const body = JSON.parse(raw) as Record<string, unknown>;
    calls.push({ body, stampOk });
    if (url.pathname !== '/public/v1/submit/sign_raw_payload' || !stampOk) return Response.json({ message: 'unauthenticated' }, { status: 401 });
    const params = body.parameters as Record<string, string>;
    const sig = await sign({ hash: params.payload as Hex, privateKey: key });
    const y = sig.yParity ?? Number(sig.v) - 27; // real viem types yParity as optional
    const result = { signRawPayloadResult: { r: sig.r.slice(2), s: sig.s.slice(2), v: opts.v === 'none' ? '' : opts.v === '27' ? (27 + y).toString(16) : `0${y}` } };
    const activity = { id: 'act-1', status: opts.status ?? 'ACTIVITY_STATUS_COMPLETED', result: opts.nested ? { activity: { result } } : result };
    return Response.json({ activity });
  }) as typeof fetch;
  return { calls, fetch: fetchFn };
}
const kms = (key: Hex, opts: Parameters<typeof fakeKms>[1] = {}) => {
  const f = fakeKms(key, opts);
  return { ...f, signer: new AwsKmsSigner({ keyId: 'alias/holdfast-agent', region: 'eu-west-2', credentials: CREDS, endpoint: 'https://kms.test/', fetch: f.fetch }) };
};
const turnkey = (key: Hex, opts: Parameters<typeof fakeTurnkey>[1] = {}, signWith: Address = AGENT) => {
  const f = fakeTurnkey(key, opts);
  return { ...f, signer: new TurnkeySigner({ organizationId: '1a2b3c4d-0000-4000-8000-000000000001', signWith, apiKey: { privateKeyHex: TK_API_KEY }, baseUrl: 'https://tk.test', fetch: f.fetch }) };
};

const ORDER = {
  types: { Order: [{ name: 'maker', type: 'address' }, { name: 'amount', type: 'uint256' }] },
  primaryType: 'Order',
  domain: { name: 'Book', chainId: 1, verifyingContract: '0x3333333333333333333333333333333333333333' },
  message: { maker: AGENT, amount: '5' },
} as const;
const TX = { chainId: 1, nonce: 7, to: USDC as Address, value: 0n, data: SMALL.data, gas: 60_000n, maxFeePerGas: 30n * 10n ** 9n, maxPriorityFeePerGas: 10n ** 9n };

describe('AWS Signature Version 4', () => {
  it("derives the signing key from AWS's documented example", () => {
    expect(signingKey('wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY', '20150830', 'us-east-1', 'iam').toString('hex')).toBe(
      'c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9',
    );
  });

  it("matches AWS's get-vanilla test vector", () => {
    const h = signV4({
      method: 'GET',
      path: '/',
      headers: { host: 'example.amazonaws.com' },
      body: '',
      region: 'us-east-1',
      service: 'service',
      credentials: CREDS,
      now: new Date('2015-08-30T12:36:00Z'),
    });
    expect(h.authorization).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31',
    );
  });
});

describe('signature plumbing', () => {
  it('parses DER strictly', () => {
    expect(parseDerSignature(derSig(5n, 7n))).toEqual({ r: 5n, s: 7n });
    expect(parseDerSignature(derSig(2n ** 255n, 2n ** 255n + 1n))).toEqual({ r: 2n ** 255n, s: 2n ** 255n + 1n });
    expect(() => parseDerSignature(Buffer.concat([derSig(5n, 7n), Buffer.from([0])]))).toThrow(RemoteSignerError);
    expect(() => parseDerSignature(Buffer.from('3006020105020107', 'hex').subarray(0, 6))).toThrow(RemoteSignerError);
    expect(() => parseDerSignature(Buffer.from('31060201050201', 'hex'))).toThrow(/not a DER sequence/);
  });

  it('derives the Ethereum address from a secp256k1 public key', () => {
    expect(addressFromPublicKey(spki(KEY))).toBe(AGENT);
  });

  it('normalises high-s and finds the recovery id; rejects signatures from any other key', async () => {
    const digest = keccak256('0x1234');
    const sig = await sign({ hash: digest, privateKey: KEY });
    const high = { r: BigInt(sig.r), s: SECP256K1_N - BigInt(sig.s) };
    const c = await canonicalSignature(digest, high, AGENT);
    expect(BigInt(c.s) <= SECP256K1_N / 2n).toBe(true);
    expect(c.s).toBe(sig.s);
    expect(c.yParity).toBe(sig.yParity);
    const other = await sign({ hash: digest, privateKey: OTHER_KEY });
    await expect(canonicalSignature(digest, { r: BigInt(other.r), s: BigInt(other.s) }, AGENT)).rejects.toThrow(/different key/);
    await expect(canonicalSignature(digest, { r: 0n, s: 1n }, AGENT)).rejects.toThrow(/out-of-range/);
  });
});

describe('AWS KMS signer', () => {
  it('signs transactions and typed data that recover to the agent, across high-s and low-s answers', async () => {
    const k = kms(KEY);
    const signer = remoteAgentSigner(k.signer, AGENT);
    for (let i = 0; i < 4; i++) {
      const raw = await signer.signTransaction({ ...TX, nonce: i });
      expect(await recoverTransactionAddress({ serializedTransaction: raw as `0x02${string}` })).toBe(AGENT);
    }
    const sig = await signer.signTypedData(ORDER as never);
    expect(await recoverTypedDataAddress({ ...(ORDER as never as object), signature: sig } as never)).toBe(AGENT);
    expect(k.calls.every((c) => c.target === 'Sign' && c.body.KeyId === 'alias/holdfast-agent')).toBe(true);
    // KMS gets the digest only: never the transaction, never anything else.
    expect(Buffer.from(String(k.calls[4]!.body.Message), 'base64').toString('hex')).toBe(hashTypedData(ORDER as never).slice(2));
  });

  it('signs sign-in messages (EIP-191) that recover to the agent, sending KMS the digest only', async () => {
    const k = kms(KEY);
    const signer = remoteAgentSigner(k.signer, AGENT);
    const message = 'app.example.com wants you to sign in with your Ethereum account:';
    const sig = await signer.signMessage(message);
    expect(await recoverAddress({ hash: hashMessage(message), signature: sig })).toBe(AGENT);
    expect(Buffer.from(String(k.calls[0]!.body.Message), 'base64').toString('hex')).toBe(hashMessage(message).slice(2));
  });

  it('startup check: right key, right spec, and a real probe signature', async () => {
    const good = kms(KEY);
    await remoteAgentSigner(good.signer, AGENT).verify();
    expect(good.calls.map((c) => c.target)).toEqual(['GetPublicKey', 'Sign']);
    expect(Buffer.from(String(good.calls[1]!.body.Message), 'base64').toString('hex')).toBe(PROBE_DIGEST.slice(2));

    await expect(remoteAgentSigner(kms(OTHER_KEY).signer, AGENT).verify()).rejects.toThrow(/holds the key for 0x/);
    await expect(remoteAgentSigner(kms(KEY, { keySpec: 'ECC_NIST_P256' }).signer, AGENT).verify()).rejects.toThrow(/needs ECC_SECG_P256K1/);
    await expect(remoteAgentSigner(kms(KEY, { fail: { status: 400, type: 'AccessDeniedException', message: 'not allowed to kms:Sign' } }).signer, AGENT).verify()).rejects.toThrow(
      /AWS KMS GetPublicKey failed: AccessDeniedException: not allowed to kms:Sign/,
    );
  });

  it('a KMS key that signs with a different key than it reports is caught on every signature', async () => {
    // GetPublicKey says AGENT, but Sign uses another key (misconfiguration or compromise).
    const reporting = fakeKms(KEY);
    const signing = fakeKms(OTHER_KEY);
    const mixed = (async (input: string | URL | Request, init: RequestInit = {}) =>
      new Headers(init.headers).get('x-amz-target') === 'TrentService.Sign' ? signing.fetch(input, init) : reporting.fetch(input, init)) as typeof fetch;
    const signer = remoteAgentSigner(new AwsKmsSigner({ keyId: 'alias/a', region: 'eu-west-2', credentials: CREDS, endpoint: 'https://kms.test/', fetch: mixed }), AGENT);
    await expect(signer.verify()).rejects.toThrow(/different key/);
    await expect(signer.signTransaction(TX)).rejects.toThrow(/different key/);
  });

  it('refuses plain-http endpoints and bad regions', () => {
    expect(() => new AwsKmsSigner({ keyId: 'alias/a', region: 'eu-west-2', credentials: CREDS, endpoint: 'http://kms.evil/' })).toThrow(/https/);
    expect(() => new AwsKmsSigner({ keyId: 'alias/a', region: 'not a region', credentials: CREDS })).toThrow(/region/);
  });

  it('end to end: an agent whose key is in KMS sends through Holdfast, and policy still decides', async () => {
    const k = kms(KEY);
    const s = buildStack({ signer: remoteAgentSigner(k.signer, AGENT) });
    queues.push(s.queue);
    const ok = (await s.send(SMALL)) as { result?: Hex };
    expect(ok.result).toMatch(/^0x[0-9a-f]{64}$/);
    expect(await recoverTransactionAddress({ serializedTransaction: s.chain.sent[0]! as `0x02${string}` })).toBe(AGENT);
    const signsBefore = k.calls.length;
    const drain = (await s.send({ to: USDC, data: SMALL.data.replace(TREASURY.slice(2).toLowerCase(), 'badbadbadbadbadbadbadbadbadbadbadbadbad0') })) as { error?: unknown };
    expect(drain).toHaveProperty('error');
    expect(signsBefore).toBe(1);
    expect(k.calls.length).toBe(signsBefore); // rejection must not invoke KMS
    expect(s.chain.sent).toHaveLength(1);
  });
});

describe('Turnkey signer', () => {
  it('stamps requests the way Turnkey verifies them', () => {
    const { key, publicKeyCompressed } = turnkeyKey({ privateKeyHex: TK_API_KEY });
    expect(publicKeyCompressed).toMatch(/^0[23][0-9a-f]{64}$/);
    const stamp = JSON.parse(Buffer.from(turnkeyStamp('{"a":1}', key, publicKeyCompressed), 'base64url').toString()) as Record<string, string>;
    expect(stamp).toMatchObject({ publicKey: publicKeyCompressed, scheme: 'SIGNATURE_SCHEME_TK_API_P256' });
    expect(stamp.signature).toMatch(/^30[0-9a-f]+$/);
  });

  it('signs transactions and typed data through sign_raw_payload with the digest only', async () => {
    const t = turnkey(KEY);
    const signer = remoteAgentSigner(t.signer, AGENT);
    const raw = await signer.signTransaction(TX);
    expect(await recoverTransactionAddress({ serializedTransaction: raw as `0x02${string}` })).toBe(AGENT);
    const sig = await signer.signTypedData(ORDER as never);
    expect(await recoverTypedDataAddress({ ...(ORDER as never as object), signature: sig } as never)).toBe(AGENT);
    expect(t.calls.every((c) => c.stampOk)).toBe(true);
    expect(t.calls[0]!.body).toMatchObject({
      type: 'ACTIVITY_TYPE_SIGN_RAW_PAYLOAD_V2',
      organizationId: '1a2b3c4d-0000-4000-8000-000000000001',
      parameters: { signWith: AGENT, encoding: 'PAYLOAD_ENCODING_HEXADECIMAL', hashFunction: 'HASH_FUNCTION_NO_OP' },
    });
  });

  it('accepts both documented response shapes and v as 0/1, 27/28 or missing', async () => {
    for (const opts of [{ nested: true }, { v: '27' as const }, { v: 'none' as const }]) {
      const raw = await remoteAgentSigner(turnkey(KEY, opts).signer, AGENT).signTransaction(TX);
      expect(await recoverTransactionAddress({ serializedTransaction: raw as `0x02${string}` })).toBe(AGENT);
    }
  });

  it('fails closed when Turnkey needs more approvals, or signs with another key', async () => {
    await expect(remoteAgentSigner(turnkey(KEY, { status: 'ACTIVITY_STATUS_CONSENSUS_NEEDED' }).signer, AGENT).signTransaction(TX)).rejects.toThrow(
      /activity is ACTIVITY_STATUS_CONSENSUS_NEEDED/,
    );
    await expect(remoteAgentSigner(turnkey(OTHER_KEY).signer, AGENT).verify()).rejects.toThrow(/different key/);
  });
});

describe('configuration and loading', () => {
  const agent = (signer: Record<string, unknown>) => ({ agents: { a: policy({ signer }) } });

  it('parses awsKms and turnkey signer specs, with sensible defaults', () => {
    const k = parsePolicyConfig(agent({ type: 'awsKms', keyId: 'alias/holdfast', region: 'us-east-1' })).get('a')!.signer;
    expect(k).toEqual({
      type: 'awsKms',
      keyId: 'alias/holdfast',
      region: 'us-east-1',
      endpoint: null,
      accessKeyIdEnv: 'AWS_ACCESS_KEY_ID',
      secretAccessKeyEnv: 'AWS_SECRET_ACCESS_KEY',
      sessionTokenEnv: 'AWS_SESSION_TOKEN',
    });
    const t = parsePolicyConfig(agent({ type: 'turnkey', organizationId: '1a2b3c4d-0000-4000-8000-000000000001' })).get('a')!.signer;
    expect(t).toEqual({ type: 'turnkey', organizationId: '1a2b3c4d-0000-4000-8000-000000000001', apiPrivateKeyEnv: 'TURNKEY_API_PRIVATE_KEY', baseUrl: null });
  });

  it('rejects bad signer specs with clear messages', () => {
    expect(() => parsePolicyConfig(agent({ type: 'awsKms', keyId: 'not a key', region: 'us-east-1' }))).toThrow(/keyId/);
    expect(() => parsePolicyConfig(agent({ type: 'awsKms', keyId: 'alias/x', region: 'mars' }))).toThrow(/region/);
    expect(() => parsePolicyConfig(agent({ type: 'awsKms', keyId: 'alias/x', region: 'us-east-1', endpoint: 'http://x' }))).toThrow(/https/);
    expect(() => parsePolicyConfig(agent({ type: 'turnkey', organizationId: 'x' }))).toThrow(/organization id/);
    expect(() => parsePolicyConfig(agent({ type: 'hsm' }))).toThrow(/"keystore", "awsKms", "turnkey" or "privateKeyEnv"/);
  });

  it('missing credentials stop startup; loaded secrets are removed from the environment', () => {
    const spec = { type: 'awsKms', keyId: 'alias/x', region: 'us-east-1', endpoint: null, accessKeyIdEnv: 'AK', secretAccessKeyEnv: 'SK', sessionTokenEnv: 'ST' } as const;
    expect(() => loadSigner(spec, {}, '.', AGENT)).toThrow(SignerConfigError);
    expect(() => loadSigner(spec, { AK: 'a' }, '.', AGENT)).toThrow(/SK \(AWS secret access key\) is not set/);
    const env: NodeJS.ProcessEnv = { AWS_ACCESS_KEY_ID: 'AKIDEXAMPLE', AWS_SECRET_ACCESS_KEY: 'secret', AWS_SESSION_TOKEN: 'tok', OTHER: 'keep' };
    const signers = loadAgentSigners(parsePolicyConfig(agent({ type: 'awsKms', keyId: 'alias/holdfast', region: 'us-east-1' })), env);
    expect(signers.get('a')!.address).toBe(AGENT);
    expect(env).toEqual({ OTHER: 'keep' });
  });

  it('startup verification names the agent that failed', async () => {
    const bad = new Map([['treasury-bot', remoteAgentSigner(kms(OTHER_KEY).signer, AGENT)]]);
    await expect(verifyAgentSigners(bad)).rejects.toThrow(/agents\.treasury-bot\.signer: .*holds the key for/);
    await verifyAgentSigners(new Map([['ok', remoteAgentSigner(kms(KEY).signer, AGENT)]]));
  });
});
