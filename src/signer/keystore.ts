/**
 * Web3 Secret Storage (keystore v3): the encrypted key file format used by geth, Foundry
 * (`cast wallet`), ethers and MetaMask exports. scrypt or PBKDF2 key derivation, AES-128-CTR,
 * keccak256 MAC. Implemented on node:crypto so no extra dependency touches key material.
 */
import { createCipheriv, createDecipheriv, pbkdf2Sync, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { keccak256, type Address, type Hex } from 'viem';

export class KeystoreError extends Error {
  override name = 'KeystoreError';
}

export interface KeystoreV3 {
  version: 3;
  id: string;
  /** Lower-case hex address without 0x (informational; the decrypted key is authoritative). */
  address: string;
  crypto: {
    cipher: 'aes-128-ctr';
    ciphertext: string;
    cipherparams: { iv: string };
    kdf: 'scrypt' | 'pbkdf2';
    kdfparams: ScryptParams | Pbkdf2Params;
    mac: string;
  };
}

interface ScryptParams {
  n: number;
  r: number;
  p: number;
  dklen: number;
  salt: string;
}
interface Pbkdf2Params {
  c: number;
  prf: 'hmac-sha256';
  dklen: number;
  salt: string;
}

/** geth "standard" strength. Tests pass a smaller N. */
export const DEFAULT_SCRYPT_N = 262_144;
export const MIN_PASSWORD_LENGTH = 12;
// Upper bounds stop a hostile keystore file from pinning the CPU or exhausting memory at startup.
const MAX_SCRYPT_N = 1 << 20;
const MAX_PBKDF2_ITERATIONS = 10_000_000;

const HEX = /^[0-9a-fA-F]*$/;
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function hexField(value: unknown, name: string, bytes?: number): Buffer {
  if (typeof value !== 'string') throw new KeystoreError(`keystore: ${name} must be a hex string`);
  const h = value.replace(/^0x/, '');
  if (!HEX.test(h) || h.length % 2 !== 0 || (bytes !== undefined && h.length !== bytes * 2)) {
    throw new KeystoreError(`keystore: ${name} is not valid hex${bytes !== undefined ? ` of ${bytes} bytes` : ''}`);
  }
  return Buffer.from(h, 'hex');
}

function intField(value: unknown, name: string, min: number, max: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new KeystoreError(`keystore: ${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function deriveKey(password: string, kdf: unknown, params: unknown): Buffer {
  if (!isRecord(params)) throw new KeystoreError('keystore: kdfparams missing');
  const salt = hexField(params.salt, 'kdfparams.salt');
  const dklen = intField(params.dklen, 'kdfparams.dklen', 32, 32);
  const pw = Buffer.from(password.normalize('NFKD'), 'utf8');
  if (kdf === 'scrypt') {
    const n = intField(params.n, 'kdfparams.n', 2, MAX_SCRYPT_N);
    if ((n & (n - 1)) !== 0) throw new KeystoreError('keystore: kdfparams.n must be a power of two');
    const r = intField(params.r, 'kdfparams.r', 1, 16);
    const p = intField(params.p, 'kdfparams.p', 1, 16);
    // RFC 7914: N < 2^(16·r). OpenSSL enforces it; say so instead of surfacing its error.
    if (16 * r < 31 && n >= 2 ** (16 * r)) throw new KeystoreError('keystore: scrypt N is too large for r (N must be below 2^(16·r))');
    return scryptSync(pw, salt, dklen, { N: n, r, p, maxmem: 256 * n * r * p + 64 * 1024 * 1024 });
  }
  if (kdf === 'pbkdf2') {
    if (params.prf !== 'hmac-sha256') throw new KeystoreError('keystore: only hmac-sha256 PBKDF2 is supported');
    const c = intField(params.c, 'kdfparams.c', 1, MAX_PBKDF2_ITERATIONS);
    return pbkdf2Sync(pw, salt, c, dklen, 'sha256');
  }
  throw new KeystoreError('keystore: kdf must be scrypt or pbkdf2');
}

const mac = (derived: Buffer, ciphertext: Buffer): Buffer =>
  Buffer.from(keccak256(`0x${Buffer.concat([derived.subarray(16, 32), ciphertext]).toString('hex')}`).slice(2), 'hex');

/** Returns the 32-byte private key. Throws KeystoreError (never echoing secrets) on any problem. */
export function decryptKeystore(json: unknown, password: string): Hex {
  const doc = typeof json === 'string' ? safeParse(json) : json;
  if (!isRecord(doc) || doc.version !== 3) throw new KeystoreError('keystore: expected a version 3 keystore');
  // geth writes `crypto`, some old tools `Crypto`.
  const c = doc.crypto ?? doc.Crypto;
  if (!isRecord(c)) throw new KeystoreError('keystore: crypto section missing');
  if (c.cipher !== 'aes-128-ctr') throw new KeystoreError('keystore: only aes-128-ctr is supported');
  const ciphertext = hexField(c.ciphertext, 'ciphertext', 32);
  const iv = hexField(isRecord(c.cipherparams) ? c.cipherparams.iv : undefined, 'cipherparams.iv', 16);
  const expected = hexField(c.mac, 'mac', 32);

  const derived = deriveKey(password, c.kdf, c.kdfparams);
  try {
    if (!timingSafeEqual(mac(derived, ciphertext), expected)) {
      throw new KeystoreError('keystore: wrong password or corrupted file');
    }
    const decipher = createDecipheriv('aes-128-ctr', derived.subarray(0, 16), iv);
    const key = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const hex = `0x${key.toString('hex')}` as Hex;
    key.fill(0);
    return hex;
  } finally {
    derived.fill(0);
  }
}

/** Encrypts a private key. `address` is written to the file for humans and tooling. */
export function encryptKeystore(
  privateKey: Hex,
  address: Address,
  password: string,
  options: { scryptN?: number } = {},
): KeystoreV3 {
  if (!/^0x[0-9a-fA-F]{64}$/.test(privateKey)) throw new KeystoreError('private key must be 32 bytes of hex');
  if (password.length < MIN_PASSWORD_LENGTH) {
    throw new KeystoreError(`password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  const n = options.scryptN ?? DEFAULT_SCRYPT_N;
  const params: ScryptParams = { n, r: 8, p: 1, dklen: 32, salt: randomBytes(32).toString('hex') };
  const derived = deriveKey(password, 'scrypt', params);
  const iv = randomBytes(16);
  const plain = Buffer.from(privateKey.slice(2), 'hex');
  try {
    const cipher = createCipheriv('aes-128-ctr', derived.subarray(0, 16), iv);
    const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
    return {
      version: 3,
      id: randomUUID(),
      address: address.slice(2).toLowerCase(),
      crypto: {
        cipher: 'aes-128-ctr',
        ciphertext: ciphertext.toString('hex'),
        cipherparams: { iv: iv.toString('hex') },
        kdf: 'scrypt',
        kdfparams: params,
        mac: mac(derived, ciphertext).toString('hex'),
      },
    };
  } finally {
    plain.fill(0);
    derived.fill(0);
  }
}

function safeParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    throw new KeystoreError('keystore: file is not valid JSON');
  }
}
