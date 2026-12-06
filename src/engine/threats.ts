/**
 * Address threats that need no simulation:
 *
 *  - Known scam addresses (a denylist file, e.g. a public phishing-address feed).
 *  - Address poisoning: the attacker sends dust from an address that shares the first and last
 *    characters with one the victim uses, hoping it gets copied from history. An agent that reads
 *    its transaction history is the perfect victim. Any address in a request that looks like a
 *    trusted address but isn't one is blocked outright, with no "approve" option.
 *
 * Addresses are collected from everything the request touches: the target, every 32-byte word of
 * calldata that holds an address (so nested multicalls and unknown functions are covered too), and
 * every string in EIP-712 domain and message fields.
 */
import { readFileSync } from 'node:fs';
import type { Hex } from 'viem';
import { addressKey, type AddressKey, type AgentPolicy } from './config.js';

export interface ThreatIntel {
  /** Lower-case addresses. */
  readonly denylist: ReadonlySet<AddressKey>;
  /** Where the list came from, shown in findings ("scamsniffer", a file name, …). */
  readonly source: string;
}

export const EMPTY_THREAT_INTEL: ThreatIntel = { denylist: new Set(), source: 'none' };

const ADDRESS_RE = /0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/g;
const ZERO = '0x0000000000000000000000000000000000000000';

/**
 * Loads a denylist from a file. Accepts any of the common formats: a JSON array of addresses, JSON
 * objects with address fields, or plain text with one address per line. Every 0x-address in the
 * file is taken, so format changes in a feed don't silently empty the list.
 */
export function loadDenylist(path: string, source = path): ThreatIntel {
  const text = readFileSync(path, 'utf8');
  const denylist = new Set<AddressKey>();
  for (const m of text.matchAll(ADDRESS_RE)) {
    const a = addressKey(m[0]);
    if (a !== ZERO) denylist.add(a);
  }
  return { denylist, source };
}

/** Addresses packed in ABI words: 12 zero bytes, then 20 bytes that aren't a small number. */
function addressesInCalldata(data: Hex, out: Set<AddressKey>): void {
  const body = data.slice(2);
  // ABI words are 32-byte aligned after the 4-byte selector (hex offset 8). Calls nested inside
  // `bytes` (multicall, execute) add another 4-byte selector each, so their words sit at hex offsets
  // 16, 24, … modulo 64. Scan every alignment up to three levels of nesting, plus offset 0.
  for (const start of [8, 16, 24, 0]) {
    for (let i = start; i + 64 <= body.length; i += 64) {
      const word = body.slice(i, i + 64);
      if (!word.startsWith('000000000000000000000000')) continue;
      const addr = word.slice(24);
      // Skip small integers (amounts, offsets, lengths, booleans) that happen to fit the shape.
      if (/^0{20}/.test(addr)) continue;
      out.add(`0x${addr.toLowerCase()}`);
    }
  }
}

function addressesInValue(value: unknown, out: Set<AddressKey>, depth = 0): void {
  if (depth > 8) return;
  if (typeof value === 'string') {
    for (const m of value.matchAll(ADDRESS_RE)) out.add(addressKey(m[0]));
  } else if (Array.isArray(value)) {
    for (const v of value) addressesInValue(v, out, depth + 1);
  } else if (typeof value === 'object' && value !== null) {
    for (const v of Object.values(value)) addressesInValue(v, out, depth + 1);
  }
}

export function counterpartiesOf(req: { to: string | null; data?: Hex; typedData?: { domain?: unknown; message?: unknown } }): Set<AddressKey> {
  const out = new Set<AddressKey>();
  if (req.to) out.add(addressKey(req.to));
  if (req.data && req.data.length > 2) addressesInCalldata(req.data, out);
  if (req.typedData) {
    addressesInValue(req.typedData.domain, out);
    addressesInValue(req.typedData.message, out);
  }
  out.delete(ZERO);
  return out;
}

/** Every address the owner has said this agent may deal with. */
export function trustedAddresses(policy: AgentPolicy): Set<AddressKey> {
  const s = new Set<AddressKey>([addressKey(policy.agentAddress), ...policy.allowedContracts, ...policy.allowedRecipients, ...policy.whitelistedSpenders]);
  for (const r of [...policy.uniswapV3Routers, ...policy.uniswapV2Routers, ...policy.universalRouters]) s.add(r);
  for (const t of policy.tokens.keys()) s.add(t);
  s.add(policy.permit2);
  if (policy.wrappedNative) s.add(policy.wrappedNative);
  return s;
}

/** Characters compared at each end. Poisoning tools typically match 4–6; wallets show 4. */
export const LOOKALIKE_CHARS = 4;

/**
 * The trusted address `addr` imitates, or null. A look-alike shares the first and last
 * LOOKALIKE_CHARS hex characters (case-insensitive) with a trusted address but is a different
 * address.
 */
export function lookalikeOf(addr: AddressKey, trusted: ReadonlySet<AddressKey>): AddressKey | null {
  if (trusted.has(addr)) return null;
  const head = addr.slice(2, 2 + LOOKALIKE_CHARS);
  const tail = addr.slice(-LOOKALIKE_CHARS);
  for (const t of trusted) {
    if (t.slice(2, 2 + LOOKALIKE_CHARS) === head && t.slice(-LOOKALIKE_CHARS) === tail) return t;
  }
  return null;
}
