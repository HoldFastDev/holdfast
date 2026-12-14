import { readFileSync } from 'node:fs';
import { getAddress, isAddress, type Address, type Hex } from 'viem';
import type { SignerSpec } from '../signer/signer.js';
import { PERMIT2_ADDRESS } from './abis.js';
import { applyChainPreset, CHAINS } from './chains.js';
import { parseFixed, PRICE_DECIMALS, USD_DECIMALS } from './usd.js';

/** Lower-cased address, used as the key for every allowlist lookup. */
export type AddressKey = string;

export const addressKey = (address: string): AddressKey => address.toLowerCase();

/**
 * A permit or transfer authorization can be redeemed without passing Holdfast again, so none may
 * last longer than this unless the owner sets maxSignatureLifetimeSec.
 */
export const DEFAULT_SIGNATURE_LIFETIME_SEC = 3600;

export interface TokenPolicy {
  standard: 'erc20' | 'erc721';
  symbol: string;
  /** ERC-20 decimals; always 0 for ERC-721. */
  decimals: number;
  /** Price per whole token (ERC-20) or per NFT (ERC-721), 18-decimal fixed point. */
  price: bigint;
}

export interface AgentPolicy {
  agentId: string;
  chainId: number;
  /** Transactions and signatures must come from this wallet (required: stops cross-agent policy use). */
  agentAddress: Address;
  /** sha256 (hex) of the bearer token this agent must present; null = no auth required. */
  authTokenSha256: string | null;
  /** Telegram user id that approves this agent's held requests (overrides OWNER_TELEGRAM_ID). */
  ownerTelegramId: string | null;
  allowedContracts: ReadonlySet<AddressKey>;
  whitelistedSpenders: ReadonlySet<AddressKey>;
  /** Where value may be sent (ERC-20/721 transfers, swap/sweep/unwrap recipients). */
  allowedRecipients: ReadonlySet<AddressKey>;
  uniswapV3Routers: ReadonlySet<AddressKey>;
  uniswapV2Routers: ReadonlySet<AddressKey>;
  /** Uniswap Universal Routers whose execute() command plans are decoded (commands 0x00–0x0e). */
  universalRouters: ReadonlySet<AddressKey>;
  /** Uniswap V4's PoolManager (it holds every V4 pool); null where it isn't known for the chain. */
  uniswapV4PoolManager: AddressKey | null;
  permit2: AddressKey;
  wrappedNative: AddressKey | null;
  /** 18-decimal fixed point. */
  nativePrice: bigint;
  tokens: ReadonlyMap<AddressKey, TokenPolicy>;
  /** Non-permit EIP-712 primary types the agent may sign without review. */
  allowedTypedDataPrimaryTypes: ReadonlySet<string>;
  /**
   * Sites the agent may sign in to with Sign-In with Ethereum (EIP-4361) via personal_sign,
   * as lowercase hosts (`app.example.com`, optionally `:port`). Empty: personal_sign is refused.
   */
  signInDomains: ReadonlySet<string>;
  /** Micro-USD. */
  maxSingleApprovalUsd: bigint;
  softLimitUsd: bigint;
  dailyLimitUsd: bigint;
  /**
   * Signed payments (EIP-3009, as x402 uses) to payees not in allowedRecipients: allowed up to
   * `maxPaymentUsd` each and `dailyLimitUsd` in total over 24 hours. null: only listed payees.
   */
  x402: { maxPaymentUsd: bigint; dailyLimitUsd: bigint } | null;
  /** Simulation guard: max net value loss on a trade, in basis points of value sent. */
  maxSlippageBps: number;
  /** Simulation guard: max absolute net loss on one trade, micro-USD. */
  maxSingleTxUsd: bigint;
  /** Worst-case gas fee (gas × maxFeePerGas) allowed per transaction, micro-USD. */
  maxTxFeeUsd: bigint;
  /** How long a permit or transfer authorization may stay usable. Always set: an hour unless the policy says otherwise. */
  maxSignatureLifetimeSec: number;
  /** Seaport orders (marketplace listings) the agent signs must end within this many seconds. */
  maxOrderLifetimeSec: number;
  /**
   * Who a Seaport order may pay besides the agent: marketplace and creator fees. What the agent
   * itself receives must still cover the value of what it sells (see maxSlippageBps).
   */
  orderFeeRecipients: ReadonlySet<AddressKey>;
  /** Aave V3 Pools whose supply / withdraw / borrow / repay calls are decoded. */
  aavePools: ReadonlySet<AddressKey>;
  /** ERC-4626 vaults whose deposit / mint / withdraw / redeem calls are decoded → their asset. */
  erc4626Vaults: ReadonlyMap<AddressKey, AddressKey>;
  /** Mandates: what the owner asked the agent to do right now (see engine/mandates.ts). */
  mandates: MandatePolicy;
  /**
   * Check each swap's on-chain floor (amountOutMinimum / amountInMaximum) against configured prices
   * and maxSlippageBps, so a hostile agent can't sign a sandwichable swap.
   */
  enforceMinOutput: boolean;
  nativeSymbol: string;
  uniswapV3Factory: AddressKey;
  uniswapV3PoolInitCodeHash: Hex;
  uniswapV2Factory: AddressKey;
  uniswapV2PairInitCodeHash: Hex;
  /** Firewall-held key (key isolation). null = the agent signs its own transactions. */
  signer: SignerSpec | null;
}

/** A host with an optional port: what EIP-4361 calls the domain. */
const SIGN_IN_HOST = /^(?=.{1,253}(?::\d{1,5})?$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(?::\d{1,5})?$/;

/** Uniswap V3 canonical factory (Ethereum, Arbitrum, Optimism, Polygon) and pool init code hash. */
export const UNISWAP_V3_FACTORY: Address = '0x1F98431c8aD98523631AE4a59f267346ea31F984';
export const UNISWAP_V3_POOL_INIT_CODE_HASH: Hex = '0xe34f199b19b2b4f47f68442619d555527d244f78a3297ea89325f843f87b8b54';
/** Uniswap V4 PoolManager on Ethereum (it differs by chain; set uniswapV4PoolManager elsewhere). */
export const UNISWAP_V4_POOL_MANAGER_MAINNET: Address = '0x000000000004444c5dc75cB358380D2e3dE08A90';
/** Uniswap V2 canonical factory (Ethereum) and pair init code hash. */
export const UNISWAP_V2_FACTORY: Address = '0x5C69bEe701ef814a2B6a3EDD4B1652CB9cc5aA6f';
export const UNISWAP_V2_PAIR_INIT_CODE_HASH: Hex = '0x96e8ac4277198ff8b6f785478aa9a39f403cb768dd02cbee326c3e7da348845f';

function readHash(value: unknown, fallback: Hex, path: string): Hex {
  const v = value ?? fallback;
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(v)) fail(path, 'must be a 32-byte hex string');
  return v.toLowerCase() as Hex;
}

export type PolicyConfig = ReadonlyMap<string, AgentPolicy>;

export class PolicyConfigError extends Error {
  override name = 'PolicyConfigError';
}

type Json = Record<string, unknown>;

const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);

function fail(path: string, message: string): never {
  throw new PolicyConfigError(`${path}: ${message}`);
}

function readAddress(value: unknown, path: string): Address {
  if (typeof value !== 'string' || !isAddress(value, { strict: false })) fail(path, 'must be a 0x address');
  return getAddress(value);
}

function readAddressSet(value: unknown, path: string, required: boolean): Set<AddressKey> {
  if (value === undefined && !required) return new Set();
  if (!Array.isArray(value)) fail(path, 'must be an array of addresses');
  return new Set(value.map((v, i) => addressKey(readAddress(v, `${path}[${i}]`))));
}

function readFixed(value: unknown, decimals: number, path: string, { positive = false } = {}): bigint {
  let n: bigint;
  try {
    n = parseFixed(value, decimals);
  } catch (err) {
    fail(path, (err as Error).message);
  }
  if (positive && n === 0n) fail(path, 'must be greater than 0');
  return n;
}

export interface MandatePolicy {
  /**
   * off: mandates are ignored. optional: a transaction that fits a mandate skips the soft-limit
   * hold (the owner already said yes). required: every transaction and signature must also fit an
   * active mandate, or it is refused.
   */
  mode: 'off' | 'optional' | 'required';
  /** Addresses whose signed mandates the agent may hand in (EIP-191 personal_sign). */
  issuers: ReadonlySet<AddressKey>;
  /** The longest a mandate may last. */
  maxLifetimeSec: number;
}

function readMandatePolicy(value: unknown, path: string): MandatePolicy {
  if (value === undefined) return { mode: 'off', issuers: new Set(), maxLifetimeSec: 86_400 };
  if (!isObject(value)) fail(path, 'must be an object: { "mode": "off" | "optional" | "required", "issuers": [...], "maxLifetimeSec": 86400 }');
  for (const k of Object.keys(value)) if (!['mode', 'issuers', 'maxLifetimeSec'].includes(k)) fail(`${path}.${k}`, 'is not a mandates setting');
  const mode = value.mode ?? 'optional';
  if (mode !== 'off' && mode !== 'optional' && mode !== 'required') fail(`${path}.mode`, 'must be "off", "optional" or "required"');
  const life = value.maxLifetimeSec ?? 86_400;
  if (typeof life !== 'number' || !Number.isInteger(life) || life < 60 || life > 2_592_000) fail(`${path}.maxLifetimeSec`, 'must be an integer between 60 and 2592000');
  return { mode, issuers: readAddressSet(value.issuers, `${path}.issuers`, false), maxLifetimeSec: life };
}

function readVaults(value: unknown, path: string): Map<AddressKey, AddressKey> {
  const vaults = new Map<AddressKey, AddressKey>();
  if (value === undefined) return vaults;
  if (!isObject(value)) fail(path, 'must be an object: { "<vault address>": "<asset address>" }');
  for (const [vault, asset] of Object.entries(value)) {
    vaults.set(addressKey(readAddress(vault, path)), addressKey(readAddress(asset, `${path}.${vault}`)));
  }
  return vaults;
}

function readTokens(value: unknown, path: string): Map<AddressKey, TokenPolicy> {
  const tokens = new Map<AddressKey, TokenPolicy>();
  if (value === undefined) return tokens;
  if (!isObject(value)) fail(path, 'must be an object keyed by token address');

  for (const [rawAddress, raw] of Object.entries(value)) {
    const p = `${path}.${rawAddress}`;
    const address = readAddress(rawAddress, p);
    if (!isObject(raw)) fail(p, 'must be an object');
    if (raw.standard !== 'erc20' && raw.standard !== 'erc721') fail(`${p}.standard`, 'must be "erc20" or "erc721"');
    if (typeof raw.symbol !== 'string' || raw.symbol.length === 0) fail(`${p}.symbol`, 'must be a non-empty string');

    let decimals = 0;
    if (raw.standard === 'erc20') {
      if (typeof raw.decimals !== 'number' || !Number.isInteger(raw.decimals) || raw.decimals < 0 || raw.decimals > 36) {
        fail(`${p}.decimals`, 'must be an integer between 0 and 36');
      }
      decimals = raw.decimals;
    }

    tokens.set(addressKey(address), {
      standard: raw.standard,
      symbol: raw.symbol,
      decimals,
      // A zero price would value an infinite approval at $0, so it is not allowed.
      price: readFixed(raw.priceUsd, PRICE_DECIMALS, `${p}.priceUsd`, { positive: true }),
    });
  }
  return tokens;
}

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

function readSigner(value: unknown, path: string): SignerSpec | null {
  if (value === undefined || value === null) return null;
  if (!isObject(value)) fail(path, 'must be an object');
  if (value.type === 'keystore') {
    if (typeof value.path !== 'string' || value.path.length === 0) fail(`${path}.path`, 'must be the path of a keystore v3 JSON file');
    const passwordEnv = value.passwordEnv ?? 'SIGNER_KEYSTORE_PASSWORD';
    if (typeof passwordEnv !== 'string' || !ENV_NAME.test(passwordEnv)) fail(`${path}.passwordEnv`, 'must be an environment variable name');
    return { type: 'keystore', path: value.path, passwordEnv };
  }
  if (value.type === 'privateKeyEnv') {
    if (typeof value.env !== 'string' || !ENV_NAME.test(value.env)) fail(`${path}.env`, 'must be an environment variable name');
    return { type: 'privateKeyEnv', env: value.env };
  }
  if (value.type === 'awsKms') {
    const keyId = value.keyId;
    if (typeof keyId !== 'string' || !/^(arn:aws[\w-]*:kms:[\w-]+:\d{12}:(key|alias)\/[\w/+=,.@-]+|alias\/[\w/+=,.@-]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$/.test(keyId)) {
      fail(`${path}.keyId`, 'must be a KMS key id, key ARN, alias name or alias ARN');
    }
    const region = value.region;
    if (typeof region !== 'string' || !/^[a-z]{2}(-[a-z]+)+-\d$/.test(region)) fail(`${path}.region`, 'must be an AWS region such as "us-east-1"');
    const endpoint = value.endpoint ?? null;
    if (endpoint !== null && (typeof endpoint !== 'string' || !/^https:\/\//.test(endpoint))) fail(`${path}.endpoint`, 'must be an https URL');
    const envName = (key: string, def: string): string => {
      const v = value[key] ?? def;
      if (typeof v !== 'string' || !ENV_NAME.test(v)) fail(`${path}.${key}`, 'must be an environment variable name');
      return v;
    };
    return {
      type: 'awsKms',
      keyId,
      region,
      endpoint,
      accessKeyIdEnv: envName('accessKeyIdEnv', 'AWS_ACCESS_KEY_ID'),
      secretAccessKeyEnv: envName('secretAccessKeyEnv', 'AWS_SECRET_ACCESS_KEY'),
      sessionTokenEnv: envName('sessionTokenEnv', 'AWS_SESSION_TOKEN'),
    };
  }
  if (value.type === 'turnkey') {
    const org = value.organizationId;
    if (typeof org !== 'string' || !/^[0-9a-fA-F-]{8,64}$/.test(org)) fail(`${path}.organizationId`, 'must be your Turnkey organization id');
    const apiPrivateKeyEnv = value.apiPrivateKeyEnv ?? 'TURNKEY_API_PRIVATE_KEY';
    if (typeof apiPrivateKeyEnv !== 'string' || !ENV_NAME.test(apiPrivateKeyEnv)) fail(`${path}.apiPrivateKeyEnv`, 'must be an environment variable name');
    const baseUrl = value.baseUrl ?? null;
    if (baseUrl !== null && (typeof baseUrl !== 'string' || !/^https:\/\//.test(baseUrl))) fail(`${path}.baseUrl`, 'must be an https URL');
    return { type: 'turnkey', organizationId: org, apiPrivateKeyEnv, baseUrl };
  }
  fail(`${path}.type`, 'must be "keystore", "awsKms", "turnkey" or "privateKeyEnv"');
}

function readAgent(agentId: string, input: unknown): AgentPolicy {
  const p = `agents.${agentId}`;
  if (!isObject(input)) fail(p, 'must be an object');
  let raw: Record<string, unknown> = input;
  if (input.chain !== undefined) {
    const name = input.chain;
    if (typeof name !== 'string' || !Object.hasOwn(CHAINS, name)) fail(`${p}.chain`, `must be one of ${Object.keys(CHAINS).join(', ')}`);
    const preset = CHAINS[name]!;
    if (input.chainId !== undefined && input.chainId !== preset.chainId) fail(`${p}.chainId`, `is ${String(input.chainId)}, but chain "${name}" is ${preset.chainId}`);
    raw = applyChainPreset(input, preset);
  }

  const chainId = raw.chainId;
  if (typeof chainId !== 'number' || !Number.isInteger(chainId) || chainId <= 0) fail(`${p}.chainId`, 'must be a positive integer');

  const softLimitUsd = readFixed(raw.softLimitUsd, USD_DECIMALS, `${p}.softLimitUsd`);
  const dailyLimitUsd = readFixed(raw.dailyLimitUsd, USD_DECIMALS, `${p}.dailyLimitUsd`);
  if (softLimitUsd > dailyLimitUsd) fail(`${p}.softLimitUsd`, 'must not exceed dailyLimitUsd');
  let x402: AgentPolicy['x402'] = null;
  if (raw.x402 !== undefined && raw.x402 !== null) {
    if (!isObject(raw.x402)) fail(`${p}.x402`, 'must be { "maxPaymentUsd": …, "dailyLimitUsd": … }');
    const maxPaymentUsd = readFixed(raw.x402.maxPaymentUsd, USD_DECIMALS, `${p}.x402.maxPaymentUsd`, { positive: true });
    const x402Daily = readFixed(raw.x402.dailyLimitUsd, USD_DECIMALS, `${p}.x402.dailyLimitUsd`, { positive: true });
    if (maxPaymentUsd > x402Daily) fail(`${p}.x402.maxPaymentUsd`, 'must not exceed x402.dailyLimitUsd');
    if (x402Daily > dailyLimitUsd) fail(`${p}.x402.dailyLimitUsd`, 'must not exceed the agent\'s dailyLimitUsd');
    x402 = { maxPaymentUsd, dailyLimitUsd: x402Daily };
  }

  const maxSlippageBps = raw.maxSlippageBps ?? 100;
  if (typeof maxSlippageBps !== 'number' || !Number.isInteger(maxSlippageBps) || maxSlippageBps < 0 || maxSlippageBps > 10_000) {
    fail(`${p}.maxSlippageBps`, 'must be an integer between 0 and 10000');
  }

  const lifetime = raw.maxSignatureLifetimeSec;
  if (lifetime !== undefined && (typeof lifetime !== 'number' || !Number.isInteger(lifetime) || lifetime < 60 || lifetime > 2_592_000)) {
    fail(`${p}.maxSignatureLifetimeSec`, 'must be an integer between 60 and 2592000');
  }

  // A listing stays fillable at today's price for as long as it's open: a day unless the owner says.
  const orderLifetime = raw.maxOrderLifetimeSec ?? 86_400;
  if (typeof orderLifetime !== 'number' || !Number.isInteger(orderLifetime) || orderLifetime < 60 || orderLifetime > 31_536_000) {
    fail(`${p}.maxOrderLifetimeSec`, 'must be an integer between 60 and 31536000');
  }

  if (raw.enforceMinOutput !== undefined && typeof raw.enforceMinOutput !== 'boolean') fail(`${p}.enforceMinOutput`, 'must be true or false');

  const authToken = raw.authTokenSha256;
  if (authToken !== undefined && (typeof authToken !== 'string' || !/^[0-9a-fA-F]{64}$/.test(authToken))) {
    fail(`${p}.authTokenSha256`, 'must be a hex sha256 digest');
  }
  if (raw.agentAddress === undefined) fail(`${p}.agentAddress`, 'is required');

  const nativeSymbol = raw.nativeSymbol ?? 'ETH';
  if (typeof nativeSymbol !== 'string' || nativeSymbol.length === 0) fail(`${p}.nativeSymbol`, 'must be a non-empty string');

  let ownerTelegramId: string | null = null;
  if (raw.ownerTelegramId !== undefined) {
    const id = String(raw.ownerTelegramId);
    if (!/^\d{1,20}$/.test(id)) fail(`${p}.ownerTelegramId`, 'must be a numeric Telegram user id');
    ownerTelegramId = id;
  }

  const primaryTypes = raw.allowedTypedDataPrimaryTypes ?? [];
  if (!Array.isArray(primaryTypes) || !primaryTypes.every((t) => typeof t === 'string')) {
    fail(`${p}.allowedTypedDataPrimaryTypes`, 'must be an array of strings');
  }

  const signInDomains = raw.signInDomains ?? [];
  if (!Array.isArray(signInDomains) || !signInDomains.every((d) => typeof d === 'string' && SIGN_IN_HOST.test(d))) {
    fail(`${p}.signInDomains`, 'must be an array of hosts such as "app.example.com" or "localhost:3000" (no scheme or path)');
  }

  return {
    agentId,
    chainId,
    agentAddress: readAddress(raw.agentAddress, `${p}.agentAddress`),
    authTokenSha256: typeof authToken === 'string' ? authToken.toLowerCase() : null,
    ownerTelegramId,
    allowedContracts: readAddressSet(raw.allowedContracts, `${p}.allowedContracts`, true),
    whitelistedSpenders: readAddressSet(raw.whitelistedSpenders, `${p}.whitelistedSpenders`, true),
    allowedRecipients: readAddressSet(raw.allowedRecipients, `${p}.allowedRecipients`, false),
    uniswapV3Routers: readAddressSet(raw.uniswapV3Routers, `${p}.uniswapV3Routers`, false),
    uniswapV2Routers: readAddressSet(raw.uniswapV2Routers, `${p}.uniswapV2Routers`, false),
    universalRouters: readAddressSet(raw.universalRouters, `${p}.universalRouters`, false),
    uniswapV4PoolManager:
      raw.uniswapV4PoolManager !== undefined
        ? addressKey(readAddress(raw.uniswapV4PoolManager, `${p}.uniswapV4PoolManager`))
        : chainId === 1
          ? addressKey(UNISWAP_V4_POOL_MANAGER_MAINNET)
          : null,
    permit2: addressKey(raw.permit2 === undefined ? PERMIT2_ADDRESS : readAddress(raw.permit2, `${p}.permit2`)),
    wrappedNative: raw.wrappedNative === undefined ? null : addressKey(readAddress(raw.wrappedNative, `${p}.wrappedNative`)),
    nativePrice: readFixed(raw.nativeUsdPrice, PRICE_DECIMALS, `${p}.nativeUsdPrice`, { positive: true }),
    tokens: readTokens(raw.tokens, `${p}.tokens`),
    allowedTypedDataPrimaryTypes: new Set(primaryTypes as string[]),
    signInDomains: new Set((signInDomains as string[]).map((d) => d.toLowerCase())),
    maxSingleApprovalUsd: readFixed(raw.maxSingleApprovalUsd, USD_DECIMALS, `${p}.maxSingleApprovalUsd`),
    softLimitUsd,
    dailyLimitUsd,
    x402,
    maxSlippageBps,
    // Defaults to the soft limit: losing more than that on one trade always blocks.
    maxSingleTxUsd: raw.maxSingleTxUsd === undefined ? softLimitUsd : readFixed(raw.maxSingleTxUsd, USD_DECIMALS, `${p}.maxSingleTxUsd`),
    maxTxFeeUsd: raw.maxTxFeeUsd === undefined ? 50_000_000n : readFixed(raw.maxTxFeeUsd, USD_DECIMALS, `${p}.maxTxFeeUsd`),
    maxSignatureLifetimeSec: typeof lifetime === 'number' ? lifetime : DEFAULT_SIGNATURE_LIFETIME_SEC,
    maxOrderLifetimeSec: orderLifetime,
    orderFeeRecipients: readAddressSet(raw.orderFeeRecipients, `${p}.orderFeeRecipients`, false),
    aavePools: readAddressSet(raw.aavePools, `${p}.aavePools`, false),
    erc4626Vaults: readVaults(raw.erc4626Vaults, `${p}.erc4626Vaults`),
    mandates: readMandatePolicy(raw.mandates, `${p}.mandates`),
    // On unless the owner turns it off: a swap with no floor can be sandwiched for its whole value.
    enforceMinOutput: raw.enforceMinOutput !== false,
    nativeSymbol,
    uniswapV3Factory: addressKey(
      raw.uniswapV3Factory === undefined ? UNISWAP_V3_FACTORY : readAddress(raw.uniswapV3Factory, `${p}.uniswapV3Factory`),
    ),
    uniswapV3PoolInitCodeHash: readHash(raw.uniswapV3PoolInitCodeHash, UNISWAP_V3_POOL_INIT_CODE_HASH, `${p}.uniswapV3PoolInitCodeHash`),
    uniswapV2Factory: addressKey(
      raw.uniswapV2Factory === undefined ? UNISWAP_V2_FACTORY : readAddress(raw.uniswapV2Factory, `${p}.uniswapV2Factory`),
    ),
    uniswapV2PairInitCodeHash: readHash(raw.uniswapV2PairInitCodeHash, UNISWAP_V2_PAIR_INIT_CODE_HASH, `${p}.uniswapV2PairInitCodeHash`),
    signer: readSigner(raw.signer, `${p}.signer`),
  };
}

/** Validates a parsed policy document: `{ "agents": { "<agentId>": { ... } } }`. */
export function parsePolicyConfig(json: unknown): PolicyConfig {
  if (!isObject(json) || !isObject(json.agents)) fail('root', 'expected { "agents": { ... } }');
  const agents = new Map<string, AgentPolicy>();
  for (const [agentId, raw] of Object.entries(json.agents)) {
    agents.set(agentId, readAgent(agentId, raw));
  }
  return agents;
}

export function loadPolicyConfigFile(path: string): PolicyConfig {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (err) {
    throw new PolicyConfigError(`cannot read policy file ${path}: ${(err as Error).message}`);
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new PolicyConfigError(`policy file ${path} is not valid JSON`);
  }
  return parsePolicyConfig(json);
}
