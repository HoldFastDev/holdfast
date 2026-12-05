/**
 * Turnkey signer: the key lives in Turnkey's secure enclaves. Holdfast authenticates with a Turnkey
 * API key (P-256) and asks for raw-payload signatures over the digest it computed.
 *
 * Requests follow Turnkey's documented API-key "stamp": the JSON body is signed with ECDSA P-256 /
 * SHA-256, DER-encoded and hex'd, wrapped with the compressed public key and the scheme in JSON,
 * base64url-encoded and sent as X-Stamp.
 */
import { createECDH, createPrivateKey, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { getAddress, isAddress, type Address, type Hex } from 'viem';
import { RemoteSignerError, type DigestSigner } from './remote.js';

const b64url = (buf: Buffer): string => buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export interface TurnkeyApiKey {
  /** 32-byte P-256 private key, hex (no 0x needed). */
  privateKeyHex: string;
}

/** Derives the KeyObject and compressed public key of a raw P-256 private key. */
export function turnkeyKey(api: TurnkeyApiKey): { key: KeyObject; publicKeyCompressed: string } {
  const hex = api.privateKeyHex.replace(/^0x/, '');
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new RemoteSignerError('Turnkey API private key must be 32 bytes of hex');
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from(hex, 'hex'));
  const pub = ecdh.getPublicKey(); // uncompressed 0x04 || X || Y
  const jwk = {
    kty: 'EC',
    crv: 'P-256',
    d: b64url(Buffer.from(hex, 'hex')),
    x: b64url(pub.subarray(1, 33)),
    y: b64url(pub.subarray(33, 65)),
  };
  return { key: createPrivateKey({ key: jwk, format: 'jwk' }), publicKeyCompressed: ecdh.getPublicKey('hex', 'compressed') };
}

/** The X-Stamp header value for a request body. */
export function turnkeyStamp(body: string, key: KeyObject, publicKeyCompressed: string): string {
  const signature = cryptoSign('sha256', Buffer.from(body, 'utf8'), { key, dsaEncoding: 'der' }).toString('hex');
  return b64url(Buffer.from(JSON.stringify({ publicKey: publicKeyCompressed, scheme: 'SIGNATURE_SCHEME_TK_API_P256', signature }), 'utf8'));
}

export interface TurnkeyOptions {
  organizationId: string;
  /** The wallet account address (or private key id) to sign with. Must be the agent's address. */
  signWith: Address;
  apiKey: TurnkeyApiKey;
  /** Default https://api.turnkey.com */
  baseUrl?: string | undefined;
  fetch?: typeof fetch;
  timeoutMs?: number;
  now?: () => number;
}

export class TurnkeySigner implements DigestSigner {
  readonly label: string;
  private readonly key: KeyObject;
  private readonly publicKey: string;
  private readonly base: URL;
  private readonly fetchFn: typeof fetch;

  constructor(private readonly opts: TurnkeyOptions) {
    if (!/^[0-9a-fA-F-]{8,64}$/.test(opts.organizationId)) throw new RemoteSignerError('invalid Turnkey organizationId');
    if (!isAddress(opts.signWith, { strict: false })) throw new RemoteSignerError('Turnkey signWith must be the agent wallet address');
    const k = turnkeyKey(opts.apiKey);
    this.key = k.key;
    this.publicKey = k.publicKeyCompressed;
    this.base = new URL(opts.baseUrl ?? 'https://api.turnkey.com');
    if (this.base.protocol !== 'https:' && !['127.0.0.1', 'localhost'].includes(this.base.hostname)) {
      throw new RemoteSignerError('the Turnkey API URL must use https');
    }
    this.fetchFn = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.label = `turnkey:${getAddress(opts.signWith)}`;
  }

  async signDigest(digest: Hex): Promise<{ r: bigint; s: bigint; yParity?: number }> {
    if (!/^0x[0-9a-fA-F]{64}$/.test(digest)) throw new RemoteSignerError('digest must be 32 bytes');
    const body = JSON.stringify({
      type: 'ACTIVITY_TYPE_SIGN_RAW_PAYLOAD_V2',
      timestampMs: String((this.opts.now ?? Date.now)()),
      organizationId: this.opts.organizationId,
      parameters: {
        signWith: getAddress(this.opts.signWith),
        payload: digest,
        encoding: 'PAYLOAD_ENCODING_HEXADECIMAL',
        // Holdfast already hashed (keccak256 / EIP-712); Turnkey must sign the digest as-is.
        hashFunction: 'HASH_FUNCTION_NO_OP',
      },
    });
    const url = new URL('/public/v1/submit/sign_raw_payload', this.base);
    let res: Response;
    try {
      res = await this.fetchFn(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-stamp': turnkeyStamp(body, this.key, this.publicKey) },
        body,
        signal: AbortSignal.timeout(this.opts.timeoutMs ?? 15_000),
      });
    } catch (err) {
      throw new RemoteSignerError(`Turnkey unreachable: ${err instanceof Error ? err.message : String(err)}`);
    }
    const text = await res.text();
    let json: Record<string, unknown> = {};
    try {
      json = JSON.parse(text) as Record<string, unknown>;
    } catch {
      // keep empty
    }
    if (!res.ok) {
      const msg = typeof json.message === 'string' ? json.message : `HTTP ${res.status}`;
      throw new RemoteSignerError(`Turnkey sign_raw_payload failed: ${msg}`);
    }
    const activity = (json.activity ?? {}) as Record<string, unknown>;
    if (activity.status !== 'ACTIVITY_STATUS_COMPLETED') {
      // e.g. ACTIVITY_STATUS_CONSENSUS_NEEDED when a Turnkey policy requires more approvals.
      throw new RemoteSignerError(`Turnkey did not sign: activity is ${String(activity.status ?? 'unknown')}`);
    }
    const result = findSignResult(activity);
    if (!result) throw new RemoteSignerError('Turnkey response has no signRawPayloadResult');
    const toBig = (v: unknown, name: string): bigint => {
      if (typeof v !== 'string' || !/^(0x)?[0-9a-fA-F]{1,64}$/.test(v)) throw new RemoteSignerError(`Turnkey returned a malformed ${name}`);
      return BigInt(v.startsWith('0x') ? v : `0x${v}`);
    };
    const v = typeof result.v === 'string' ? Number.parseInt(result.v, 16) : NaN;
    return { r: toBig(result.r, 'r'), s: toBig(result.s, 's'), ...(v === 0 || v === 1 ? { yParity: v } : v === 27 || v === 28 ? { yParity: v - 27 } : {}) };
  }

  /** Turnkey has no "get address" for an address-based signWith: the address is the configuration. */
  async fetchAddress(): Promise<Address> {
    return getAddress(this.opts.signWith);
  }
}

/** The docs show the result both at activity.result and nested one level deeper; accept either. */
function findSignResult(activity: Record<string, unknown>): Record<string, unknown> | null {
  const result = activity.result as Record<string, unknown> | undefined;
  if (!result) return null;
  if (result.signRawPayloadResult) return result.signRawPayloadResult as Record<string, unknown>;
  const nested = (result.activity as Record<string, unknown> | undefined)?.result as Record<string, unknown> | undefined;
  return (nested?.signRawPayloadResult as Record<string, unknown> | undefined) ?? null;
}
