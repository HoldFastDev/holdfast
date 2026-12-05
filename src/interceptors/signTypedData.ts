import { getAddress, hashTypedData, isAddress, type Address, type Hex } from 'viem';
import { RpcError } from '../jsonrpc.js';
import { errorMessage, log } from '../logger.js';

type TypedDataDefinition = Parameters<typeof hashTypedData>[0];

export interface TypedDataPayload {
  types: Record<string, unknown>;
  primaryType: string;
  domain: Record<string, unknown>;
  message: Record<string, unknown>;
}

export interface DecodedTypedData {
  kind: 'typedData';
  /** The account asked to sign. */
  from: Address;
  /** domain.verifyingContract — the contract that will consume the signature. */
  to: Address | null;
  /** Typed data moves no native value itself; amounts (e.g. Permit.value) live in `data.message`. */
  value: null;
  /** The full EIP-712 payload. */
  data: TypedDataPayload;
  /** domain.chainId, if present. */
  chainId: number | null;
  primaryType: string;
  domainName: string | null;
  /** EIP-712 digest that would be signed; null if viem could not encode the payload. */
  digest: Hex | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function toChainId(value: unknown): number | null {
  if (typeof value !== 'number' && typeof value !== 'string' && typeof value !== 'bigint') return null;
  try {
    const n = BigInt(value);
    return n > 0n && n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : null;
  } catch {
    return null;
  }
}

/** Decodes the params of eth_signTypedData_v4: `[address, typedData]` (typedData as JSON string or object). */
export function decodeTypedData(params: unknown): DecodedTypedData {
  if (!Array.isArray(params) || params.length !== 2) {
    throw new RpcError('eth_signTypedData_v4 expects params: [address, typedData]');
  }

  const [address, rawPayload] = params as [unknown, unknown];
  if (typeof address !== 'string' || !isAddress(address, { strict: false })) {
    throw new RpcError('Invalid signer address');
  }

  let payload: unknown = rawPayload;
  if (typeof payload === 'string') {
    try {
      payload = JSON.parse(payload);
    } catch {
      throw new RpcError('Invalid typed data: not valid JSON');
    }
  }

  if (
    !isRecord(payload) ||
    !isRecord(payload.types) ||
    !isRecord(payload.domain) ||
    !isRecord(payload.message) ||
    typeof payload.primaryType !== 'string'
  ) {
    throw new RpcError('Invalid typed data: expected { types, primaryType, domain, message }');
  }

  const data: TypedDataPayload = {
    types: payload.types,
    primaryType: payload.primaryType,
    domain: payload.domain,
    message: payload.message,
  };

  const verifyingContract = data.domain.verifyingContract;
  const domainName = data.domain.name;

  // Best effort: a digest is useful for audit logs, but failing to compute one must not
  // block the request — the policy decides what to do with an undecodable payload.
  let digest: Hex | null = null;
  try {
    digest = hashTypedData(data as unknown as TypedDataDefinition);
  } catch (err) {
    log.warn('typed_data.digest_failed', { reason: errorMessage(err) });
  }

  return {
    kind: 'typedData',
    from: getAddress(address),
    to:
      typeof verifyingContract === 'string' && isAddress(verifyingContract, { strict: false })
        ? getAddress(verifyingContract)
        : null,
    value: null,
    data,
    chainId: toChainId(data.domain.chainId),
    primaryType: data.primaryType,
    domainName: typeof domainName === 'string' ? domainName : null,
    digest,
  };
}

/** Fields written to the log for an intercepted signature request. */
export function describeTypedData(td: DecodedTypedData): Record<string, unknown> {
  return {
    from: td.from,
    to: td.to,
    value: td.value,
    chainId: td.chainId,
    primaryType: td.primaryType,
    domainName: td.domainName,
    digest: td.digest,
    data: { domain: td.data.domain, message: td.data.message },
  };
}
