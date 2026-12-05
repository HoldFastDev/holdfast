/**
 * AWS KMS signer: the key is an asymmetric KMS key (key spec ECC_SECG_P256K1, usage SIGN_VERIFY).
 * It never leaves KMS; Holdfast sends 32-byte digests to the KMS `Sign` API.
 *
 * No AWS SDK: requests are signed with Signature Version 4 here (about 60 lines, tested against
 * AWS's published test vector), which keeps Holdfast's dependency list short.
 */
import { createHash, createHmac } from 'node:crypto';
import type { Address, Hex } from 'viem';
import { addressFromPublicKey, parseDerSignature, RemoteSignerError, type DigestSigner } from './remote.js';

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string | undefined;
}

const sha256hex = (data: string | Uint8Array): string => createHash('sha256').update(data).digest('hex');
const hmac = (key: string | Buffer, data: string): Buffer => createHmac('sha256', key).update(data, 'utf8').digest();

/** `20150830T123600Z` */
export const amzDate = (d: Date): string => d.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');

export function signingKey(secret: string, date: string, region: string, service: string): Buffer {
  return hmac(hmac(hmac(hmac(`AWS4${secret}`, date), region), service), 'aws4_request');
}

/**
 * SigV4 for a request with no query string. Returns the headers to send (including Authorization).
 * `headers` must include host; names are lower-cased and all of them are signed.
 */
export function signV4(p: {
  method: string;
  path: string;
  headers: Record<string, string>;
  body: string;
  region: string;
  service: string;
  credentials: AwsCredentials;
  now: Date;
}): Record<string, string> {
  const stamp = amzDate(p.now);
  const date = stamp.slice(0, 8);
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(p.headers)) headers[k.toLowerCase()] = v.trim().replace(/\s+/g, ' ');
  headers['x-amz-date'] = stamp;
  if (p.credentials.sessionToken) headers['x-amz-security-token'] = p.credentials.sessionToken;
  const names = Object.keys(headers).sort();
  const canonicalHeaders = names.map((n) => `${n}:${headers[n]}\n`).join('');
  const signedHeaders = names.join(';');
  const canonicalRequest = [p.method, p.path, '', canonicalHeaders, signedHeaders, sha256hex(p.body)].join('\n');
  const scope = `${date}/${p.region}/${p.service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', stamp, scope, sha256hex(canonicalRequest)].join('\n');
  const signature = createHmac('sha256', signingKey(p.credentials.secretAccessKey, date, p.region, p.service)).update(toSign, 'utf8').digest('hex');
  headers.authorization = `AWS4-HMAC-SHA256 Credential=${p.credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return headers;
}

// secp256k1 OID 1.3.132.0.10, as it appears inside a SubjectPublicKeyInfo.
const SECP256K1_OID = Buffer.from('06052b8104000a', 'hex');

export interface AwsKmsOptions {
  keyId: string;
  region: string;
  credentials: AwsCredentials;
  /** Override for tests or VPC endpoints. Default https://kms.<region>.amazonaws.com */
  endpoint?: string | undefined;
  fetch?: typeof fetch;
  timeoutMs?: number;
  now?: () => Date;
}

export class AwsKmsSigner implements DigestSigner {
  readonly label: string;
  private readonly endpoint: URL;
  private readonly fetchFn: typeof fetch;

  constructor(private readonly opts: AwsKmsOptions) {
    if (!/^[a-z]{2}(-[a-z]+)+-\d$/.test(opts.region)) throw new RemoteSignerError(`invalid AWS region "${opts.region}"`);
    this.endpoint = new URL(opts.endpoint ?? `https://kms.${opts.region}.amazonaws.com/`);
    if (this.endpoint.protocol !== 'https:' && !['127.0.0.1', 'localhost'].includes(this.endpoint.hostname)) {
      throw new RemoteSignerError('the KMS endpoint must use https');
    }
    this.fetchFn = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.label = `aws-kms:${opts.keyId}`;
  }

  private async call(target: 'Sign' | 'GetPublicKey', payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const body = JSON.stringify(payload);
    const headers = signV4({
      method: 'POST',
      path: this.endpoint.pathname || '/',
      headers: { host: this.endpoint.host, 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': `TrentService.${target}` },
      body,
      region: this.opts.region,
      service: 'kms',
      credentials: this.opts.credentials,
      now: (this.opts.now ?? (() => new Date()))(),
    });
    delete headers.host; // set by fetch from the URL
    let res: Response;
    try {
      res = await this.fetchFn(this.endpoint, { method: 'POST', headers, body, signal: AbortSignal.timeout(this.opts.timeoutMs ?? 10_000) });
    } catch (err) {
      throw new RemoteSignerError(`AWS KMS unreachable: ${err instanceof Error ? err.message : String(err)}`);
    }
    const text = await res.text();
    let json: Record<string, unknown> = {};
    try {
      json = JSON.parse(text) as Record<string, unknown>;
    } catch {
      // fall through with the status
    }
    if (!res.ok) {
      const kind = String(json.__type ?? '').split('#').pop() || `HTTP ${res.status}`;
      const msg = typeof json.message === 'string' ? json.message : typeof json.Message === 'string' ? json.Message : '';
      throw new RemoteSignerError(`AWS KMS ${target} failed: ${kind}${msg ? `: ${msg}` : ''}`);
    }
    return json;
  }

  async signDigest(digest: Hex): Promise<{ r: bigint; s: bigint }> {
    if (!/^0x[0-9a-fA-F]{64}$/.test(digest)) throw new RemoteSignerError('digest must be 32 bytes');
    const out = await this.call('Sign', {
      KeyId: this.opts.keyId,
      Message: Buffer.from(digest.slice(2), 'hex').toString('base64'),
      MessageType: 'DIGEST',
      SigningAlgorithm: 'ECDSA_SHA_256',
    });
    if (typeof out.Signature !== 'string') throw new RemoteSignerError('AWS KMS returned no signature');
    return parseDerSignature(Buffer.from(out.Signature, 'base64'));
  }

  async fetchAddress(): Promise<Address> {
    const out = await this.call('GetPublicKey', { KeyId: this.opts.keyId });
    const spec = out.KeySpec ?? out.CustomerMasterKeySpec;
    if (spec !== 'ECC_SECG_P256K1') throw new RemoteSignerError(`KMS key ${this.opts.keyId} is ${String(spec)}; Ethereum needs ECC_SECG_P256K1`);
    if (out.KeyUsage !== undefined && out.KeyUsage !== 'SIGN_VERIFY') throw new RemoteSignerError(`KMS key ${this.opts.keyId} is not a signing key`);
    if (typeof out.PublicKey !== 'string') throw new RemoteSignerError('AWS KMS returned no public key');
    const spki = Buffer.from(out.PublicKey, 'base64');
    if (!spki.includes(SECP256K1_OID)) throw new RemoteSignerError('KMS public key is not on secp256k1');
    return addressFromPublicKey(spki);
  }
}
