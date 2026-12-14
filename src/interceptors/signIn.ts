/**
 * Sign-In with Ethereum (EIP-4361) for agents whose key the firewall holds.
 *
 * personal_sign stays refused for everything else: an arbitrary signed message can authorise
 * anything off-chain (old marketplace orders, raw transaction hashes). A sign-in message is safe
 * to sign only when it is unmistakably a login, for a site the owner listed, as this agent, on
 * this chain, issued just now. Every one of those is checked here; anything else is refused.
 */
import type { Address } from 'viem';

export interface SignInPolicy {
  /** Lowercase hosts (with optional :port) the agent may sign in to. */
  domains: ReadonlySet<string>;
  chainId: number;
  address: Address;
  /** If set, an Expiration Time may be at most this far ahead. */
  maxLifetimeSec: number | null;
}

export interface SignInMessage {
  domain: string;
  address: string;
  statement: string | null;
  uri: string;
  version: string;
  chainId: number;
  nonce: string;
  issuedAt: string;
  expirationTime: string | null;
  notBefore: string | null;
}

export type SignInCheck = { ok: true; message: SignInMessage; text: string } | { ok: false; reason: string };

const MAX_MESSAGE_BYTES = 4096;
/** How far "Issued At" may be from the firewall's clock. */
const ISSUED_AT_TOLERANCE_MS = 10 * 60 * 1000;
const HEADER = / wants you to sign in with your Ethereum account:$/;
const FIELD_ORDER = ['URI', 'Version', 'Chain ID', 'Nonce', 'Issued At', 'Expiration Time', 'Not Before', 'Request ID'] as const;
const REQUIRED = new Set(['URI', 'Version', 'Chain ID', 'Nonce', 'Issued At']);
const ISO_8601 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

/** personal_sign params are [message, address]; the message is 0x-hex bytes (or, from some clients, plain text). */
export function decodePersonalMessage(params: unknown): { text: string; address: string } | { error: string } {
  if (!Array.isArray(params) || params.length < 2 || typeof params[0] !== 'string' || typeof params[1] !== 'string') {
    return { error: 'personal_sign params must be [message, address]' };
  }
  const [data, address] = params as [string, string];
  let bytes: Buffer;
  if (/^0x(?:[0-9a-fA-F]{2})*$/.test(data)) bytes = Buffer.from(data.slice(2), 'hex');
  else bytes = Buffer.from(data, 'utf8');
  if (bytes.length === 0 || bytes.length > MAX_MESSAGE_BYTES) return { error: `message must be 1-${MAX_MESSAGE_BYTES} bytes` };
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return { error: 'message is not UTF-8 text (raw hashes and binary data are never signed)' };
  }
  return { text, address };
}

export function parseSignInMessage(text: string): SignInMessage | null {
  if (/[\r\u0000-\u0008\u000b-\u001f\u007f]/.test(text)) return null;
  const lines = text.split('\n');
  const header = lines[0] ?? '';
  if (!HEADER.test(header)) return null;
  let domain = header.replace(HEADER, '');
  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(domain);
  if (scheme) {
    if (!/^https?$/i.test(scheme[1]!)) return null;
    domain = domain.slice(scheme[0].length);
  }
  const address = lines[1] ?? '';
  if (!/^0x[0-9a-fA-F]{40}$/.test(address) || lines[2] !== '') return null;

  let i = 3;
  let statement: string | null = null;
  if (lines[i] !== '' && lines[i] !== undefined && !lines[i]!.startsWith('URI: ')) {
    statement = lines[i]!;
    i++;
    if (lines[i] !== '') return null;
    i++;
  } else if (lines[i] === '') {
    i++;
  }

  const fields = new Map<string, string>();
  let order = 0;
  for (; i < lines.length; i++) {
    const line = lines[i]!;
    if (line === 'Resources:') {
      // Only "- <uri>" lines may follow, to the end.
      if (!lines.slice(i + 1).every((l) => /^- \S+$/.test(l))) return null;
      break;
    }
    const m = /^([A-Za-z ]+): (.+)$/.exec(line);
    if (!m) return null;
    const at = FIELD_ORDER.indexOf(m[1] as (typeof FIELD_ORDER)[number]);
    if (at < order || fields.has(m[1]!)) return null;
    order = at + 1;
    fields.set(m[1]!, m[2]!);
  }
  for (const k of REQUIRED) if (!fields.has(k)) return null;

  const chainId = Number(fields.get('Chain ID'));
  if (!Number.isSafeInteger(chainId) || chainId <= 0) return null;
  const nonce = fields.get('Nonce')!;
  if (!/^[A-Za-z0-9]{8,}$/.test(nonce)) return null;
  const issuedAt = fields.get('Issued At')!;
  const expirationTime = fields.get('Expiration Time') ?? null;
  if (!ISO_8601.test(issuedAt) || (expirationTime !== null && !ISO_8601.test(expirationTime))) return null;
  const notBefore = fields.get('Not Before');
  if (notBefore !== undefined && !ISO_8601.test(notBefore)) return null;

  return { domain, address, statement, uri: fields.get('URI')!, version: fields.get('Version')!, chainId, nonce, issuedAt, expirationTime, notBefore: notBefore ?? null };
}

/** Decides whether this personal_sign request is a sign-in the policy allows. */
export function checkSignIn(params: unknown, policy: SignInPolicy, now: number = Date.now()): SignInCheck {
  if (policy.domains.size === 0) return { ok: false, reason: 'personal_sign is disabled for this agent (no signInDomains in its policy)' };
  const decoded = decodePersonalMessage(params);
  if ('error' in decoded) return { ok: false, reason: decoded.error };
  if (decoded.address.toLowerCase() !== policy.address.toLowerCase()) return { ok: false, reason: `signer ${decoded.address} is not this agent` };

  const message = parseSignInMessage(decoded.text);
  if (!message) return { ok: false, reason: 'only Sign-In with Ethereum (EIP-4361) messages are signed, and this is not one' };

  const domain = message.domain.toLowerCase();
  if (!policy.domains.has(domain)) return { ok: false, reason: `sign-in domain ${message.domain} is not in signInDomains` };
  if (message.address.toLowerCase() !== policy.address.toLowerCase()) return { ok: false, reason: 'the message signs in a different account' };
  if (message.chainId !== policy.chainId) return { ok: false, reason: `the message is for chain ${message.chainId}, not ${policy.chainId}` };
  if (message.version !== '1') return { ok: false, reason: `unsupported sign-in version ${message.version}` };

  // The URI must point at the same site: a message naming one domain and a different URI is phishing.
  let uri: URL;
  try {
    uri = new URL(message.uri);
  } catch {
    return { ok: false, reason: 'the message URI is not a valid URL' };
  }
  const local = /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(uri.host);
  if (uri.protocol !== 'https:' && !(local && uri.protocol === 'http:')) return { ok: false, reason: 'the message URI must use https' };
  if (uri.host.toLowerCase() !== domain) return { ok: false, reason: `the message URI host ${uri.host} does not match its domain ${message.domain}` };

  const issued = Date.parse(message.issuedAt);
  if (Math.abs(issued - now) > ISSUED_AT_TOLERANCE_MS) return { ok: false, reason: 'the message was not issued within the last 10 minutes' };
  // A signed sign-in is a login anyone holding it can replay, so it must end, and soon.
  if (message.expirationTime === null) return { ok: false, reason: 'the message has no Expiration Time, so the sign-in would never expire' };
  const expires = Date.parse(message.expirationTime);
  if (expires <= now) return { ok: false, reason: 'the message has already expired' };
  if (policy.maxLifetimeSec !== null && expires - now > policy.maxLifetimeSec * 1000) {
    return { ok: false, reason: `the message stays valid longer than maxSignatureLifetimeSec (${policy.maxLifetimeSec}s)` };
  }
  if (message.notBefore !== null && Date.parse(message.notBefore) >= expires) {
    return { ok: false, reason: 'the message only becomes valid after it expires' };
  }
  return { ok: true, message, text: decoded.text };
}
