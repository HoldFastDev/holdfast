/**
 * Signers whose private key lives in a key-management service (AWS KMS, Turnkey, …), never in
 * Holdfast's memory. Holdfast computes the exact digest (EIP-1559 signing hash or EIP-712 hash),
 * asks the service to sign that digest, normalises the signature and checks that it recovers to the
 * agent's address before using it. A misconfigured or compromised service can therefore never make
 * Holdfast broadcast a signature for a different key.
 */
import { getAddress, hashMessage, hashTypedData, keccak256, recoverAddress, serializeTransaction, type Address, type Hex } from 'viem';
import type { TypedDataPayload } from '../interceptors/signTypedData.js';
import type { AgentSigner, Eip1559Fields } from './signer.js';

/** secp256k1 group order. */
export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const HALF_N = SECP256K1_N / 2n;

export class RemoteSignerError extends Error {
  override name = 'RemoteSignerError';
}

/** A service that signs 32-byte digests with one secp256k1 key. */
export interface DigestSigner {
  /** Human-readable source, for logs ("aws-kms:alias/agent", "turnkey:0x…"). */
  readonly label: string;
  /** Signs a 32-byte digest. May return a recovery id (Turnkey) or not (KMS). */
  signDigest(digest: Hex): Promise<{ r: bigint; s: bigint; yParity?: number }>;
  /** The address of the key, as reported by the service (used once at startup). */
  fetchAddress(): Promise<Address>;
}

const hex32 = (n: bigint): Hex => `0x${n.toString(16).padStart(64, '0')}`;

/** keccak256("Holdfast signer startup check v1") */
export const PROBE_DIGEST: Hex = keccak256(`0x${Buffer.from('Holdfast signer startup check v1', 'utf8').toString('hex')}`);

/**
 * Turns (r, s) from any ECDSA implementation into the canonical Ethereum form: low-s (EIP-2), with
 * the recovery id found by recovery against the expected address. Throws if no recovery id matches.
 */
export async function canonicalSignature(
  digest: Hex,
  sig: { r: bigint; s: bigint; yParity?: number },
  expected: Address,
): Promise<{ r: Hex; s: Hex; yParity: number }> {
  let { r, s } = sig;
  if (r <= 0n || r >= SECP256K1_N || s <= 0n || s >= SECP256K1_N) throw new RemoteSignerError('signer returned an out-of-range signature');
  let flipped = false;
  if (s > HALF_N) {
    s = SECP256K1_N - s;
    flipped = true;
  }
  const candidates = sig.yParity === 0 || sig.yParity === 1 ? [flipped ? sig.yParity ^ 1 : sig.yParity, flipped ? sig.yParity : sig.yParity ^ 1] : [0, 1];
  for (const yParity of candidates) {
    let who: Address;
    try {
      who = await recoverAddress({ hash: digest, signature: { r: hex32(r), s: hex32(s), yParity } });
    } catch {
      continue;
    }
    if (who.toLowerCase() === expected.toLowerCase()) return { r: hex32(r), s: hex32(s), yParity };
  }
  throw new RemoteSignerError(`signature does not belong to ${expected}: the signing service used a different key`);
}

/** An AgentSigner backed by a remote digest signer, pinned to the policy's agentAddress. */
export function remoteAgentSigner(remote: DigestSigner, expectedAddress: Address): AgentSigner & { verify(): Promise<void>; readonly label: string } {
  const address = getAddress(expectedAddress);
  return {
    address,
    label: remote.label,
    /**
     * Startup check, fail closed: the service reports the right key, and a probe signature over a
     * fixed digest recovers to agentAddress (proving the credentials can actually sign). The probe
     * digest is keccak256 of a constant string, so it can never be a valid transaction or message.
     */
    async verify() {
      const actual = await remote.fetchAddress();
      if (actual.toLowerCase() !== address.toLowerCase()) {
        throw new RemoteSignerError(`${remote.label} holds the key for ${actual}, but agentAddress is ${address}`);
      }
      await canonicalSignature(PROBE_DIGEST, await remote.signDigest(PROBE_DIGEST), address);
    },
    async signTransaction(tx: Eip1559Fields & { nonce: number }) {
      const unsigned = {
        type: 'eip1559' as const,
        chainId: tx.chainId,
        nonce: tx.nonce,
        to: tx.to,
        value: tx.value,
        data: tx.data,
        gas: tx.gas,
        maxFeePerGas: tx.maxFeePerGas,
        maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
      };
      const digest = keccak256(serializeTransaction(unsigned));
      const signature = await canonicalSignature(digest, await remote.signDigest(digest), address);
      return serializeTransaction(unsigned, signature);
    },
    async signTypedData(data: TypedDataPayload) {
      const digest = hashTypedData(data as unknown as Parameters<typeof hashTypedData>[0]);
      const { r, s, yParity } = await canonicalSignature(digest, await remote.signDigest(digest), address);
      return `${r}${s.slice(2)}${(27 + yParity).toString(16)}` as Hex;
    },
    async signMessage(message: string) {
      const digest = hashMessage(message);
      const { r, s, yParity } = await canonicalSignature(digest, await remote.signDigest(digest), address);
      return `${r}${s.slice(2)}${(27 + yParity).toString(16)}` as Hex;
    },
  };
}

// ── small DER helpers (ECDSA signatures and SubjectPublicKeyInfo) ──

function readLength(buf: Uint8Array, at: number): [number, number] {
  const first = buf[at];
  if (first === undefined) throw new RemoteSignerError('truncated DER');
  if (first < 0x80) return [first, at + 1];
  const n = first & 0x7f;
  if (n === 0 || n > 2) throw new RemoteSignerError('unsupported DER length');
  let len = 0;
  for (let i = 0; i < n; i++) {
    const b = buf[at + 1 + i];
    if (b === undefined) throw new RemoteSignerError('truncated DER');
    len = (len << 8) | b;
  }
  return [len, at + 1 + n];
}

/** DER `SEQUENCE { INTEGER r, INTEGER s }` → (r, s). Strict: rejects trailing bytes. */
export function parseDerSignature(der: Uint8Array): { r: bigint; s: bigint } {
  if (der[0] !== 0x30) throw new RemoteSignerError('signature is not a DER sequence');
  const [seqLen, body] = readLength(der, 1);
  if (body + seqLen !== der.length) throw new RemoteSignerError('DER signature has the wrong length');
  const ints: bigint[] = [];
  let at = body;
  for (let k = 0; k < 2; k++) {
    if (der[at] !== 0x02) throw new RemoteSignerError('DER signature component is not an INTEGER');
    const [len, start] = readLength(der, at + 1);
    if (len === 0 || len > 33 || start + len > der.length) throw new RemoteSignerError('DER INTEGER has a bad length');
    ints.push(BigInt(`0x${Buffer.from(der.subarray(start, start + len)).toString('hex')}`));
    at = start + len;
  }
  if (at !== der.length) throw new RemoteSignerError('trailing bytes after DER signature');
  return { r: ints[0]!, s: ints[1]! };
}

/** Uncompressed secp256k1 point (from a SubjectPublicKeyInfo or raw 65 bytes) → Ethereum address. */
export function addressFromPublicKey(spkiOrRaw: Uint8Array): Address {
  // The uncompressed point is the last 65 bytes (0x04 || X || Y) of an SPKI for secp256k1.
  if (spkiOrRaw.length < 65) throw new RemoteSignerError('public key is too short');
  const point = spkiOrRaw.subarray(spkiOrRaw.length - 65);
  if (point[0] !== 0x04) throw new RemoteSignerError('public key is not an uncompressed EC point');
  const hash = keccak256(`0x${Buffer.from(point.subarray(1)).toString('hex')}`);
  return getAddress(`0x${hash.slice(-40)}`);
}
