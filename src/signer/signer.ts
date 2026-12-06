import { readFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { getAddress, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import type { TypedDataPayload } from '../interceptors/signTypedData.js';
import { AwsKmsSigner } from './aws.js';
import { decryptKeystore, KeystoreError } from './keystore.js';
import { remoteAgentSigner } from './remote.js';
import { TurnkeySigner } from './turnkey.js';

/** A fully specified EIP-1559 transaction, minus the nonce (the firewall assigns it at signing time). */
export interface Eip1559Fields {
  chainId: number;
  to: Address;
  value: bigint;
  data: Hex;
  gas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

/**
 * Holds one agent's private key inside the firewall process. The agent never sees it, so a
 * hijacked agent has nothing to sign with except the firewall, which only signs what passes policy.
 */
export interface AgentSigner {
  readonly address: Address;
  signTransaction(tx: Eip1559Fields & { nonce: number }): Promise<Hex>;
  signTypedData(data: TypedDataPayload): Promise<Hex>;
  /** EIP-191 personal message. Only ever called for sign-in messages the policy allows (src/interceptors/signIn.ts). */
  signMessage(message: string): Promise<Hex>;
  /** Remote signers: proves at startup that the service holds the right key and can sign. */
  verify?(): Promise<void>;
}

/** Where an agent's key comes from (policies.json `signer`). */
export type SignerSpec =
  | { type: 'keystore'; path: string; passwordEnv: string }
  /** Development only: the key sits in an environment variable in plaintext. */
  | { type: 'privateKeyEnv'; env: string }
  /** The key never leaves AWS KMS (key spec ECC_SECG_P256K1). */
  | {
      type: 'awsKms';
      keyId: string;
      region: string;
      endpoint: string | null;
      accessKeyIdEnv: string;
      secretAccessKeyEnv: string;
      sessionTokenEnv: string;
    }
  /** The key never leaves Turnkey; Holdfast authenticates with a Turnkey API key. */
  | { type: 'turnkey'; organizationId: string; apiPrivateKeyEnv: string; baseUrl: string | null };

export class SignerConfigError extends Error {
  override name = 'SignerConfigError';
}

const PRIVATE_KEY = /^0x[0-9a-fA-F]{64}$/;

export function signerFromPrivateKey(privateKey: Hex): AgentSigner {
  if (!PRIVATE_KEY.test(privateKey)) throw new SignerConfigError('private key must be 0x followed by 64 hex characters');
  const account = privateKeyToAccount(privateKey);
  type TypedArg = Parameters<typeof account.signTypedData>[0];
  return {
    address: getAddress(account.address),
    signTransaction: (tx) =>
      account.signTransaction({
        type: 'eip1559',
        chainId: tx.chainId,
        nonce: tx.nonce,
        to: tx.to,
        value: tx.value,
        data: tx.data,
        gas: tx.gas,
        maxFeePerGas: tx.maxFeePerGas,
        maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
      }),
    // Same payload the policy engine evaluated (types, primaryType, domain, message).
    signTypedData: (data) => account.signTypedData(data as unknown as TypedArg),
    signMessage: (message) => account.signMessage({ message }),
  };
}

/** Loads a signer. Error messages never contain key material or passwords. */
export function loadSigner(
  spec: SignerSpec,
  env: NodeJS.ProcessEnv = process.env,
  baseDir: string = process.cwd(),
  agentAddress?: Address,
): AgentSigner {
  if (spec.type === 'privateKeyEnv') {
    const key = env[spec.env]?.trim();
    if (!key) throw new SignerConfigError(`environment variable ${spec.env} (agent private key) is not set`);
    if (!PRIVATE_KEY.test(key)) throw new SignerConfigError(`environment variable ${spec.env} is not a 32-byte hex private key`);
    return signerFromPrivateKey(key as Hex);
  }

  if (spec.type === 'awsKms' || spec.type === 'turnkey') {
    if (!agentAddress) throw new SignerConfigError(`${spec.type} signers need the agent's agentAddress`);
    const need = (name: string, what: string): string => {
      const v = env[name]?.trim();
      if (!v) throw new SignerConfigError(`environment variable ${name} (${what}) is not set`);
      return v;
    };
    if (spec.type === 'awsKms') {
      const kms = new AwsKmsSigner({
        keyId: spec.keyId,
        region: spec.region,
        endpoint: spec.endpoint ?? undefined,
        credentials: {
          accessKeyId: need(spec.accessKeyIdEnv, 'AWS access key id'),
          secretAccessKey: need(spec.secretAccessKeyEnv, 'AWS secret access key'),
          sessionToken: env[spec.sessionTokenEnv]?.trim() || undefined,
        },
      });
      return remoteAgentSigner(kms, agentAddress);
    }
    const tk = new TurnkeySigner({
      organizationId: spec.organizationId,
      signWith: agentAddress,
      apiKey: { privateKeyHex: need(spec.apiPrivateKeyEnv, 'Turnkey API private key') },
      baseUrl: spec.baseUrl ?? undefined,
    });
    return remoteAgentSigner(tk, agentAddress);
  }

  const password = env[spec.passwordEnv];
  if (!password) throw new SignerConfigError(`environment variable ${spec.passwordEnv} (keystore password) is not set`);
  const path = isAbsolute(spec.path) ? spec.path : resolve(baseDir, spec.path);
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (err) {
    throw new SignerConfigError(`cannot read keystore ${spec.path}: ${(err as NodeJS.ErrnoException).code ?? 'read error'}`);
  }
  try {
    return signerFromPrivateKey(decryptKeystore(text, password));
  } catch (err) {
    if (err instanceof KeystoreError) throw new SignerConfigError(`${spec.path}: ${err.message}`);
    throw err;
  }
}

/** The environment variables holding this spec's secrets (removed from the environment after loading). */
export function secretEnvsOf(spec: SignerSpec): string[] {
  switch (spec.type) {
    case 'keystore':
      return [spec.passwordEnv];
    case 'privateKeyEnv':
      return [spec.env];
    case 'awsKms':
      return [spec.accessKeyIdEnv, spec.secretAccessKeyEnv, spec.sessionTokenEnv];
    case 'turnkey':
      return [spec.apiPrivateKeyEnv];
  }
}
