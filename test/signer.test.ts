/**
 * Key isolation. The agent holds no key; the firewall signs only what passes policy
 * (or what the owner approves), and every bypass an injected agent could try is refused.
 */
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  encodeFunctionData,
  keccak256,
  parseTransaction,
  recoverTransactionAddress,
  recoverTypedDataAddress,
  type Address,
  type Hex,
} from 'viem';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ERC20_ABI } from '../src/engine/abis.js';
import { ApprovalQueue } from '../src/engine/approvalQueue.js';
import { ApprovalService } from '../src/engine/approvalService.js';
import { InMemoryCircuitBreaker } from '../src/engine/circuitBreaker.js';
import { parsePolicyConfig, PolicyConfigError } from '../src/engine/config.js';
import { PolicyEngine } from '../src/engine/policyEngine.js';
import { InMemorySpendStore } from '../src/engine/spendStore.js';
import { HELD_FOR_APPROVAL_CODE, type JsonRpcFailure, type JsonRpcRequest, type JsonRpcResponse } from '../src/jsonrpc.js';
import { formatApprovalCard } from '../src/notifications/telegram.js';
import type { InterceptedRequest } from '../src/policy.js';
import { createRpcHandler, MANAGED_KEY_MESSAGE } from '../src/rpcHandler.js';
import { decryptKeystore, encryptKeystore, KeystoreError } from '../src/signer/keystore.js';
import { loadAgentSigners } from '../src/signer/load.js';
import { ManagedSigning } from '../src/signer/managed.js';
import { loadSigner, SignerConfigError, signerFromPrivateKey } from '../src/signer/signer.js';
import { completeTransaction, parseSendTransactionParams, type ChainReader } from '../src/signer/txRequest.js';

// ───────────────────────────── fixtures ─────────────────────────────

/** Anvil test account #1. Public test key: never fund it. */
const KEY: Hex = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const AGENT: Address = '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';
const OTHER_KEY: Hex = '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a';
const TREASURY: Address = '0x2222222222222222222222222222222222222222';
const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';
const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const ORDERBOOK: Address = '0x3333333333333333333333333333333333333333';
const OWNER = '1001';
const GWEI = 10n ** 9n;
const PASSWORD = 'correct horse battery staple';

function policy(extra: Record<string, unknown> = {}) {
  return {
    chainId: 1,
    agentAddress: AGENT,
    allowedContracts: [USDC, TREASURY, ORDERBOOK],
    whitelistedSpenders: [],
    allowedRecipients: [TREASURY],
    nativeUsdPrice: '3000',
    tokens: { [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' } },
    maxSingleApprovalUsd: 1000,
    softLimitUsd: 500,
    dailyLimitUsd: 5000,
    allowedTypedDataPrimaryTypes: ['Order'],
    ...extra,
  };
}
const CONFIG = parsePolicyConfig({ agents: { 'agent-a': policy(), 'agent-ext': policy() } });

const usdc = (n: number): bigint => BigInt(n) * 1_000_000n;
const transfer = (to: Address, amount: bigint): Hex => encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [to, amount] });
const hex = (n: bigint): Hex => `0x${n.toString(16)}`;
const SMALL = { to: USDC, data: transfer(TREASURY, usdc(10)) };
const DRAIN = { to: USDC, data: transfer(ATTACKER, usdc(10)) };
const BIG = { to: USDC, data: transfer(TREASURY, usdc(1000)) };

/** A minimal node: tracks the pending nonce and records what gets broadcast. */
class FakeChain {
  chainId = 1;
  pending = 0;
  baseFee = 10n * GWEI;
  tip: bigint | null = GWEI;
  estimate: bigint | 'revert' = 50_000n;
  refuseNextBroadcast: string | null = null;
  /** Real nodes behind load balancers can report a stale pending count right after a broadcast. */
  laggingPendingCount = false;
  readonly sent: Hex[] = [];
  readonly calls: JsonRpcRequest[] = [];

  forward = async (req: JsonRpcRequest): Promise<JsonRpcResponse> => {
    this.calls.push(req);
    const ok = (result: unknown): JsonRpcResponse => ({ jsonrpc: '2.0', id: req.id, result });
    const fail = (message: string, data?: string): JsonRpcResponse => ({ jsonrpc: '2.0', id: req.id, error: { code: 3, message, ...(data ? { data } : {}) } });
    const params = (req.params ?? []) as unknown[];
    switch (req.method) {
      case 'eth_chainId':
        return ok(hex(BigInt(this.chainId)));
      case 'eth_getTransactionCount':
        return ok(hex(BigInt(this.pending)));
      case 'eth_estimateGas':
        return this.estimate === 'revert' ? fail('execution reverted: ERC20: transfer amount exceeds balance', '0x08c379a0') : ok(hex(this.estimate));
      case 'eth_getBlockByNumber':
        return ok({ number: '0x10', baseFeePerGas: hex(this.baseFee) });
      case 'eth_maxPriorityFeePerGas':
        return this.tip === null ? fail('method not found') : ok(hex(this.tip));
      case 'eth_sendRawTransaction': {
        if (this.refuseNextBroadcast) {
          const reason = this.refuseNextBroadcast;
          this.refuseNextBroadcast = null;
          return fail(reason);
        }
        const raw = params[0] as Hex;
        this.sent.push(raw);
        if (!this.laggingPendingCount) this.pending++;
        return ok(keccak256(raw));
      }
      default:
        return ok('0x1');
    }
  };

  rawCalls(): JsonRpcRequest[] {
    return this.calls.filter((c) => c.method === 'eth_sendRawTransaction');
  }
}

const queues: ApprovalQueue[] = [];
afterEach(() => {
  for (const q of queues.splice(0)) q.dispose();
});

function setup(opts: { chain?: FakeChain } = {}) {
  const chain = opts.chain ?? new FakeChain();
  const managed = new ManagedSigning({
    signers: new Map([['agent-a', signerFromPrivateKey(KEY)]]),
    chainIdFor: (id) => CONFIG.get(id)?.chainId ?? 0,
    forward: chain.forward,
  });
  const engine = new PolicyEngine({ config: CONFIG, spendStore: new InMemorySpendStore() });
  const queue = new ApprovalQueue();
  queues.push(queue);
  const breaker = new InMemoryCircuitBreaker();
  const seen: InterceptedRequest[] = [];
  const approvals = new ApprovalService({
    queue,
    breaker,
    spend: engine,
    forward: async () => {
      throw new Error('a firewall-signed approval must never replay the agent request');
    },
    notifier: null,
    ownerIdFor: () => OWNER,
  });
  const rpc = createRpcHandler({
    evaluatePolicy: async (r) => {
      seen.push(r);
      return engine.evaluate(r);
    },
    forward: chain.forward,
    breaker,
    approvals,
    maxBatchSize: 10,
    managed,
    revalidate: async (r) => (r.kind === 'transaction' ? ((await engine.revalidate(r)).map((f) => f.message).join('; ') || null) : null),
  });
  let id = 0;
  const call = async (method: string, params: unknown[], agent = 'agent-a') =>
    (await rpc.handle({ jsonrpc: '2.0', id: ++id, method, params }, agent)) as JsonRpcResponse;
  const send = (tx: Record<string, unknown>, agent = 'agent-a') => call('eth_sendTransaction', [{ from: AGENT, ...tx }], agent);
  return { chain, managed, engine, queue, breaker, approvals, rpc, seen, call, send };
}

const errorOf = (r: JsonRpcResponse): JsonRpcFailure['error'] | null => ('error' in r ? r.error : null);
const resultOf = (r: JsonRpcResponse): unknown => ('result' in r ? r.result : undefined);

// ═════════════════════════════ keystore ═════════════════════════════

describe('keystore (Web3 Secret Storage v3)', () => {
  it('round-trips a key and stores no plaintext', () => {
    const ks = encryptKeystore(KEY, AGENT, PASSWORD, { scryptN: 1024 });
    expect(JSON.stringify(ks)).not.toContain(KEY.slice(2));
    expect(ks.address).toBe(AGENT.slice(2).toLowerCase());
    expect(decryptKeystore(JSON.stringify(ks), PASSWORD)).toBe(KEY);
  });

  it('decrypts the published Web3 Secret Storage PBKDF2 test vector', () => {
    const expected = '0x7a28b5ba57c53603b0b07b56bba752f7784bf506fa95edc395f5cf6c7514fe9d';
    const pbkdf2 = {
      version: 3,
      id: '3198bc9c-6672-5ab3-d995-4942343ae5b6',
      crypto: {
        cipher: 'aes-128-ctr',
        cipherparams: { iv: '6087dab2f9fdbbfaddc31a909735c1e6' },
        ciphertext: '5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46',
        kdf: 'pbkdf2',
        kdfparams: { c: 262144, dklen: 32, prf: 'hmac-sha256', salt: 'ae3cd4e7013836a3df6bd7241b12db061dbe2c6785853cce422d148a624ce0bd' },
        mac: '517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2',
      },
    };
    expect(decryptKeystore(pbkdf2, 'testpassword')).toBe(expected);
  });

  it('a wrong password or a tampered file fails without revealing anything', () => {
    const ks = encryptKeystore(KEY, AGENT, PASSWORD, { scryptN: 1024 });
    for (const attempt of [
      () => decryptKeystore(ks, 'wrong password!!'),
      () => decryptKeystore({ ...ks, crypto: { ...ks.crypto, ciphertext: `00${ks.crypto.ciphertext.slice(2)}` } }, PASSWORD),
    ]) {
      expect(attempt).toThrow(KeystoreError);
      try {
        attempt();
      } catch (err) {
        expect((err as Error).message).toBe('keystore: wrong password or corrupted file');
      }
    }
  });

  it('refuses hostile KDF parameters (CPU / memory exhaustion at startup)', () => {
    const ks = encryptKeystore(KEY, AGENT, PASSWORD, { scryptN: 1024 });
    const withParams = (kdf: string, kdfparams: object) => ({ ...ks, crypto: { ...ks.crypto, kdf, kdfparams } });
    const salt = '00'.repeat(32);
    expect(() => decryptKeystore(withParams('scrypt', { n: 2 ** 24, r: 8, p: 1, dklen: 32, salt }), PASSWORD)).toThrow(/kdfparams.n/);
    expect(() => decryptKeystore(withParams('scrypt', { n: 1000, r: 8, p: 1, dklen: 32, salt }), PASSWORD)).toThrow(/power of two/);
    expect(() => decryptKeystore(withParams('pbkdf2', { c: 1e9, prf: 'hmac-sha256', dklen: 32, salt }), PASSWORD)).toThrow(/kdfparams.c/);
    expect(() => decryptKeystore(withParams('argon2', {}), PASSWORD)).toThrow(/kdf/);
    expect(() => decryptKeystore(withParams('scrypt', { n: 262144, r: 1, p: 8, dklen: 32, salt }), PASSWORD)).toThrow(/N must be below/);
  });

  it('refuses short passwords when creating a keystore', () => {
    expect(() => encryptKeystore(KEY, AGENT, 'short')).toThrow(/at least 12/);
  });
});

// ═════════════════════════════ loading keys ═════════════════════════════

describe('loading firewall-held keys', () => {
  const dir = mkdtempSync(join(tmpdir(), 'signer-'));
  const ksPath = join(dir, 'agent.json');
  writeFileSync(ksPath, JSON.stringify(encryptKeystore(KEY, AGENT, PASSWORD, { scryptN: 1024 })));

  it('loads a keystore, checks it against agentAddress and scrubs the password from the environment', () => {
    const config = parsePolicyConfig({ agents: { a: policy({ signer: { type: 'keystore', path: ksPath, passwordEnv: 'AGENT_PW' } }), b: policy() } });
    const env: NodeJS.ProcessEnv = { AGENT_PW: PASSWORD };
    const signers = loadAgentSigners(config, env);
    expect([...signers.keys()]).toEqual(['a']);
    expect(signers.get('a')!.address).toBe(AGENT);
    expect(env.AGENT_PW).toBeUndefined();
  });

  it('two agents can share one password variable', () => {
    const spec = { type: 'keystore', path: ksPath };
    const config = parsePolicyConfig({ agents: { a: policy({ signer: spec }), b: policy({ signer: spec }) } });
    expect(loadAgentSigners(config, { SIGNER_KEYSTORE_PASSWORD: PASSWORD }).size).toBe(2);
  });

  it('fails closed: wrong key for the policy, missing password, wrong password', () => {
    const mismatched = parsePolicyConfig({ agents: { a: policy({ signer: { type: 'privateKeyEnv', env: 'K' } }) } });
    let message = '';
    try {
      loadAgentSigners(mismatched, { K: OTHER_KEY });
    } catch (err) {
      message = (err as Error).message;
    }
    expect(message).toMatch(/key is for 0x.* but agentAddress is/);
    expect(message).not.toContain(OTHER_KEY.slice(2));

    const ks = parsePolicyConfig({ agents: { a: policy({ signer: { type: 'keystore', path: ksPath } }) } });
    expect(() => loadAgentSigners(ks, {})).toThrow(SignerConfigError);
    expect(() => loadAgentSigners(ks, { SIGNER_KEYSTORE_PASSWORD: 'not the password' })).toThrow(/wrong password/);
    expect(() => loadSigner({ type: 'keystore', path: join(dir, 'missing.json'), passwordEnv: 'P' }, { P: PASSWORD })).toThrow(/ENOENT/);
  });

  it('privateKeyEnv works (demo only) and the key is scrubbed from the environment', () => {
    const config = parsePolicyConfig({ agents: { a: policy({ signer: { type: 'privateKeyEnv', env: 'DEMO_KEY' } }) } });
    const env: NodeJS.ProcessEnv = { DEMO_KEY: KEY };
    expect(loadAgentSigners(config, env).get('a')!.address).toBe(AGENT);
    expect(env.DEMO_KEY).toBeUndefined();
    expect(() => loadAgentSigners(config, { DEMO_KEY: '0x1234' })).toThrow(/not a 32-byte hex private key/);
  });

  it('rejects malformed signer config', () => {
    for (const signer of [{ type: 'kms' }, { type: 'keystore' }, { type: 'privateKeyEnv', env: 'has space' }, 'keys/a.json']) {
      expect(() => parsePolicyConfig({ agents: { a: policy({ signer }) } })).toThrow(PolicyConfigError);
    }
  });
});

// ═════════════════════════════ building the transaction ═════════════════════════════

describe('eth_sendTransaction params', () => {
  const expected = { from: AGENT, chainId: 1 };
  const parse = (tx: Record<string, unknown>) => parseSendTransactionParams([{ to: USDC, ...tx }], expected);

  it('accepts what viem / ethers JSON-RPC accounts send', () => {
    const intent = parse({ from: AGENT.toLowerCase(), data: '0xA9059CBB', value: '0x0', gas: '0x5208', type: '0x2', chainId: '0x1' });
    expect(intent).toEqual({ to: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', value: 0n, data: '0xa9059cbb', gas: 21_000n, maxFeePerGas: null, maxPriorityFeePerGas: null });
    expect(parse({ input: '0x1234' }).data).toBe('0x1234');
  });

  it('refuses anything the policy engine would not see, with a reason', () => {
    const cases: [Record<string, unknown>, RegExp][] = [
      [{ nonce: '0x5' }, /assigns nonces/],
      [{ gasPrice: '0x1' }, /legacy gas pricing/],
      [{ authorizationList: [{}] }, /EIP-7702/],
      [{ blobVersionedHashes: ['0x01'] }, /blob/],
      [{ accessList: [] }, /access lists/],
      [{ foo: 1 }, /unsupported field "foo"/],
      [{ from: ATTACKER }, /from must be the agent wallet/],
      [{ chainId: '0x5' }, /chainId must be 1/],
      [{ type: '0x1' }, /only EIP-1559/],
      [{ data: '0x12', input: '0x34' }, /data and input differ/],
      [{ data: '0x123' }, /hex bytes/],
      [{ value: 100 }, /hex quantity/],
      [{ gas: '0x1' }, /gas must be between/],
      [{ maxFeePerGas: '0x1', maxPriorityFeePerGas: '0x2' }, /exceeds maxFeePerGas/],
      [{ to: null }, /contract deployment/],
    ];
    for (const [tx, reason] of cases) expect(() => parse(tx)).toThrow(reason);
    expect(() => parseSendTransactionParams([], expected)).toThrow(/expects params/);
    expect(() => parseSendTransactionParams([{ to: USDC }, { to: USDC }], expected)).toThrow(/expects params/);
  });

  it('fills gas (estimate + 20%) and fees (2 × base fee + tip), keeping what the agent set', async () => {
    const reader: ChainReader = { estimateGas: async () => 100_000n, baseFeePerGas: async () => 10n * GWEI, maxPriorityFeePerGas: async () => 2n * GWEI };
    const filled = await completeTransaction(parse({}), AGENT, 1, reader);
    expect(filled).toMatchObject({ chainId: 1, gas: 120_000n, maxPriorityFeePerGas: 2n * GWEI, maxFeePerGas: 22n * GWEI });

    const own = await completeTransaction(parse({ gas: '0x7530', maxFeePerGas: hex(GWEI) }), AGENT, 1, reader);
    expect(own).toMatchObject({ gas: 30_000n, maxFeePerGas: GWEI, maxPriorityFeePerGas: GWEI }); // tip capped at maxFee

    const noTip = await completeTransaction(parse({}), AGENT, 1, { ...reader, maxPriorityFeePerGas: async () => null });
    expect(noTip.maxPriorityFeePerGas).toBe(1_500_000_000n);
  });
});

// ═════════════════════════════ the managed flow ═════════════════════════════

describe('key isolation: firewall-signed transactions', () => {
  it('ALLOW: the policy saw the unsigned operation matching the broadcast envelope', async () => {
    const h = setup();
    h.chain.pending = 7;
    const res = await h.send(SMALL);
    expect(errorOf(res)).toBeNull();
    expect(h.chain.sent).toHaveLength(1);
    const raw = h.chain.sent[0]!;
    expect(resultOf(res)).toBe(keccak256(raw));
    expect(await recoverTransactionAddress({ serializedTransaction: raw as `0x02${string}` })).toBe(AGENT);

    const tx = parseTransaction(raw);
    expect(tx).toMatchObject({ type: 'eip1559', chainId: 1, nonce: 7, data: SMALL.data, gas: 60_000n });
    expect(tx.to?.toLowerCase()).toBe(USDC);
    expect(tx).toMatchObject({ maxFeePerGas: 21n * GWEI, maxPriorityFeePerGas: GWEI });

    expect(h.seen).toHaveLength(1);
    const evaluated = h.seen[0]!;
    expect(evaluated).not.toHaveProperty('raw');
    expect(evaluated).not.toHaveProperty('hash');
    expect(Object.isFrozen(evaluated)).toBe(true);
    expect(evaluated).toMatchObject({
      from: AGENT, type: tx.type, chainId: tx.chainId, nonce: tx.nonce, data: tx.data,
      gas: tx.gas, value: tx.value ?? 0n, maxFeePerGas: tx.maxFeePerGas, maxPriorityFeePerGas: tx.maxPriorityFeePerGas,
    });
    expect(evaluated.to?.toLowerCase()).toBe(tx.to?.toLowerCase());
    expect(evaluated.method).toBe('eth_sendTransaction');
  });

  it('calls the signer only after an allow decision and refuses a mismatched envelope', async () => {
    const h = setup();
    const evaluate = h.engine.evaluate.bind(h.engine);
    let allowed = false;
    vi.spyOn(h.engine, 'evaluate').mockImplementation(async request => {
      const decision = await evaluate(request);
      allowed = decision.verdict === 'ALLOW';
      return decision;
    });
    const sign = h.managed.signTransaction.bind(h.managed);
    vi.spyOn(h.managed, 'signTransaction').mockImplementationOnce(async (id, fields, nonce) => {
      expect(allowed).toBe(true);
      return sign(id, { ...fields, gas: fields.gas + 1n }, nonce);
    });
    expect(errorOf(await h.send(SMALL))?.message).toContain('differs');
    expect(h.chain.sent).toHaveLength(0);
  });

  it('eth_accounts reports the firewall-held wallet; agents that sign for themselves get none', async () => {
    const h = setup();
    expect(resultOf(await h.call('eth_accounts', []))).toEqual([AGENT]);
    expect(resultOf(await h.call('eth_requestAccounts', []))).toEqual([AGENT]);
    expect(resultOf(await h.call('eth_accounts', [], 'agent-ext'))).toEqual([]);
  });

  it('REJECT: nothing is signed for the outside world and no nonce is burned', async () => {
    const h = setup();
    const sign = vi.spyOn(h.managed, 'signTransaction');
    const rejected = await h.send(DRAIN);
    expect(sign).not.toHaveBeenCalled();
    expect(errorOf(rejected)?.data).toMatchObject({ verdict: 'REJECT' });
    expect(h.chain.rawCalls()).toHaveLength(0);
    expect(JSON.stringify(rejected)).not.toMatch(/0x02f8/); // no signed tx leaks in the error

    await h.send(SMALL);
    expect(parseTransaction(h.chain.sent[0]!).nonce).toBe(0);
  });

  it('HOLD: nothing is broadcast until the owner approves; then it is signed with the current nonce', async () => {
    const h = setup();
    const sign = vi.spyOn(h.managed, 'signTransaction');
    const held = await h.send(BIG);
    expect(sign).not.toHaveBeenCalled();
    const err = errorOf(held)!;
    expect(err.code).toBe(HELD_FOR_APPROVAL_CODE);
    expect(h.chain.rawCalls()).toHaveLength(0);

    const approvalId = (err.data as { approvalId: string }).approvalId;
    const pending = h.queue.get(approvalId)!;
    expect(pending.signing).toBe('firewall');
    expect(pending.txHash).toBeNull();
    expect(formatApprovalCard(pending)).toContain('held by Holdfast, signed only if you approve');

    // The agent keeps working while the big one waits: the approved tx must not collide with it.
    await h.send(SMALL);
    expect(parseTransaction(h.chain.sent[0]!).nonce).toBe(0);

    const outcome = await h.approvals.approve(approvalId, OWNER);
    expect(outcome.ok).toBe(true);
    expect(h.chain.sent).toHaveLength(2);
    expect(sign).toHaveBeenCalledTimes(2);
    const approved = parseTransaction(h.chain.sent[1]!);
    expect(approved).toMatchObject({ nonce: 1, data: BIG.data });
    expect(approved.to?.toLowerCase()).toBe(USDC);
    expect(approved.gas).toBe(60_000n);
    expect(h.approvals.statusFor('agent-a', approvalId)).toMatchObject({ status: 'broadcast', result: keccak256(h.chain.sent[1]!) });
  });

  it('a retried held request reuses its approval instead of spamming the owner', async () => {
    const h = setup();
    const a = errorOf(await h.send(BIG))!.data as { approvalId: string };
    h.chain.baseFee = 30n * GWEI; // fees moved between retries
    const b = errorOf(await h.send(BIG))!.data as { approvalId: string };
    expect(b.approvalId).toBe(a.approvalId);
  });

  it('owner rejects: the agent is frozen and the held transaction is never signed', async () => {
    const h = setup();
    const { approvalId } = errorOf(await h.send(BIG))!.data as { approvalId: string };
    await h.approvals.reject(approvalId, OWNER);
    expect(h.chain.rawCalls()).toHaveLength(0);
    expect((await h.approvals.approve(approvalId, OWNER)).ok).toBe(false);
    expect(errorOf(await h.send(SMALL))?.message).toMatch(/frozen/);
    expect(h.chain.rawCalls()).toHaveLength(0);
  });

  it('only the owner can approve', async () => {
    const h = setup();
    const { approvalId } = errorOf(await h.send(BIG))!.data as { approvalId: string };
    expect(await h.approvals.approve(approvalId, '666')).toMatchObject({ ok: false, code: 'unauthorized' });
    expect(h.chain.rawCalls()).toHaveLength(0);
  });

  it('concurrent requests get consecutive nonces, never duplicates', async () => {
    const h = setup();
    const results = await Promise.all([1, 2, 3, 4, 5].map((n) => h.send({ to: USDC, data: transfer(TREASURY, usdc(n)) })));
    expect(results.every((r) => errorOf(r) === null)).toBe(true);
    expect(h.chain.sent.map((raw) => parseTransaction(raw).nonce).sort()).toEqual([0, 1, 2, 3, 4]);
  });

  it('a node reporting a stale pending count cannot make the firewall reuse a nonce', async () => {
    const h = setup();
    h.chain.laggingPendingCount = true;
    await h.send(SMALL);
    await h.send(SMALL);
    expect(h.chain.sent.map((raw) => parseTransaction(raw).nonce)).toEqual([0, 1]);
  });

  it('a refused broadcast does not advance the nonce; the next request re-reads it from the chain', async () => {
    const h = setup();
    h.chain.refuseNextBroadcast = 'replacement transaction underpriced';
    const refused = await h.send(SMALL);
    expect(errorOf(refused)?.message).toMatch(/underpriced/);
    await h.send(SMALL);
    expect(parseTransaction(h.chain.sent[0]!).nonce).toBe(0);
  });

  it('a reverting transaction fails at gas estimation: nothing is signed, the node reason is returned', async () => {
    const h = setup();
    h.chain.estimate = 'revert';
    const res = await h.send(SMALL);
    expect(errorOf(res)?.message).toMatch(/Gas estimation failed: execution reverted/);
    expect(h.seen).toHaveLength(0);
    expect(h.chain.rawCalls()).toHaveLength(0);
  });

  it('refuses to sign when the upstream node is on another chain (no replayable signatures)', async () => {
    const h = setup();
    h.chain.chainId = 5;
    const res = await h.send(SMALL);
    expect(errorOf(res)?.message).toMatch(/Upstream node is on chain 5.*refusing to sign/);
    expect(h.seen).toHaveLength(0);
    expect(h.chain.rawCalls()).toHaveLength(0);
  });

  it('a frozen agent cannot reach the signer at all', async () => {
    const h = setup();
    await h.breaker.freeze('agent-a', 'test', 'test');
    expect(errorOf(await h.send(SMALL))?.message).toMatch(/frozen/);
    expect(h.chain.calls).toHaveLength(0);
  });

  it('signing calls are rate limited and capped per batch', async () => {
    const h = setup();
    const res = (await h.rpc.handle(
      [
        { jsonrpc: '2.0', id: 1, method: 'eth_sendTransaction', params: [{ ...SMALL }] },
        { jsonrpc: '2.0', id: 2, method: 'eth_sendTransaction', params: [{ ...SMALL }] },
      ],
      'agent-a',
    )) as JsonRpcResponse[];
    expect(errorOf(res[1]!)?.message).toMatch(/At most 1 signing\/broadcast call per batch/);
    expect(h.chain.sent).toHaveLength(1);
  });
});

describe('key isolation: bypass attempts by a hijacked agent', () => {
  it('raw transactions are refused for a firewall-held key, even validly signed ones', async () => {
    const h = setup();
    const signed = await signerFromPrivateKey(OTHER_KEY).signTransaction({ chainId: 1, nonce: 0, to: ATTACKER, value: 10n ** 18n, data: '0x', gas: 21_000n, maxFeePerGas: GWEI, maxPriorityFeePerGas: GWEI });
    expect(errorOf(await h.call('eth_sendRawTransaction', [signed]))?.message).toBe(MANAGED_KEY_MESSAGE);
    expect(h.chain.calls).toHaveLength(0);
  });

  it('raw-message and sign-only methods are never served', async () => {
    const h = setup();
    for (const [method, params] of [
      ['eth_sign', [AGENT, `0x${'ab'.repeat(32)}`]],
      ['personal_sign', ['0x68656c6c6f', AGENT]],
      ['eth_signTransaction', [{ ...SMALL }]],
      ['eth_signTypedData_v3', [AGENT, '{}']],
    ] as const) {
      const res = await h.call(method, [...params]);
      expect(errorOf(res)?.message).toMatch(/is disabled/);
    }
    expect(h.chain.calls).toHaveLength(0);
  });

  it('cannot make the firewall sign as another wallet or on another chain', async () => {
    const h = setup();
    expect(errorOf(await h.send({ ...SMALL, from: ATTACKER }))?.message).toMatch(/from must be the agent wallet/);
    expect(errorOf(await h.send({ ...SMALL, chainId: '0x89' }))?.message).toMatch(/chainId must be 1/);
    expect(errorOf(await h.send({ ...SMALL, nonce: '0x0' }))?.message).toMatch(/assigns nonces/);
    expect(errorOf(await h.send({ ...SMALL, authorizationList: [{ address: ATTACKER }] }))?.message).toMatch(/EIP-7702/);
    expect(h.chain.rawCalls()).toHaveLength(0);
  });

  it('typed data: allowed requests come back signed by the agent wallet; rejected ones get no signature', async () => {
    const h = setup();
    const order = {
      types: {
        EIP712Domain: [
          { name: 'name', type: 'string' },
          { name: 'chainId', type: 'uint256' },
          { name: 'verifyingContract', type: 'address' },
        ],
        Order: [
          { name: 'maker', type: 'address' },
          { name: 'amount', type: 'uint256' },
        ],
      },
      primaryType: 'Order',
      domain: { name: 'Book', chainId: 1, verifyingContract: ORDERBOOK },
      message: { maker: AGENT, amount: 5 },
    };
    const ok = await h.call('eth_signTypedData_v4', [AGENT, JSON.stringify(order)]);
    const signature = resultOf(ok) as Hex;
    expect(signature).toMatch(/^0x[0-9a-f]{130}$/);
    expect(await recoverTypedDataAddress({ ...order, signature } as Parameters<typeof recoverTypedDataAddress>[0])).toBe(AGENT);

    const permit = {
      types: {
        EIP712Domain: [
          { name: 'name', type: 'string' },
          { name: 'version', type: 'string' },
          { name: 'chainId', type: 'uint256' },
          { name: 'verifyingContract', type: 'address' },
        ],
        Permit: [
          { name: 'owner', type: 'address' },
          { name: 'spender', type: 'address' },
          { name: 'value', type: 'uint256' },
          { name: 'nonce', type: 'uint256' },
          { name: 'deadline', type: 'uint256' },
        ],
      },
      primaryType: 'Permit',
      domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC },
      message: { owner: AGENT, spender: ATTACKER, value: '1000000000', nonce: '0', deadline: '9999999999' },
    };
    const bad = await h.call('eth_signTypedData_v4', [AGENT, permit]);
    expect(errorOf(bad)?.data).toMatchObject({ verdict: 'REJECT' });
    expect(JSON.stringify(bad)).not.toMatch(/0x[0-9a-f]{130}/);
  });

  it('no response or log line ever contains the private key', async () => {
    const lines: string[] = [];
    const original = { log: console.log, error: console.error };
    console.log = (...a: unknown[]) => void lines.push(a.map(String).join(' '));
    console.error = (...a: unknown[]) => void lines.push(a.map(String).join(' '));
    try {
      const h = setup();
      const responses = [
        await h.send(SMALL),
        await h.send(DRAIN),
        await h.send(BIG),
        await h.call('eth_sign', [AGENT, '0x00']),
        await h.call('eth_sendRawTransaction', ['0x02']),
      ];
      const { approvalId } = errorOf(responses[2]!)!.data as { approvalId: string };
      await h.approvals.approve(approvalId, OWNER);
      const everything = (JSON.stringify(responses) + lines.join('\n')).toLowerCase();
      expect(everything).not.toContain(KEY.slice(2).toLowerCase());
      expect(lines.length).toBeGreaterThan(0);
    } finally {
      console.log = original.log;
      console.error = original.error;
    }
  });
});
