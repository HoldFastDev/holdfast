import { createHash } from 'node:crypto';
import { keccak256, parseTransaction, recoverTransactionAddress, serializeTransaction } from 'viem';
import { ApprovalQueueFullError, type HoldInput } from './engine/approvalQueue.js';
import type { MandateService } from './engine/mandateService.js';
import type { ApprovalService } from './engine/approvalService.js';
import type { CircuitBreaker, FreezeRecord } from './engine/circuitBreaker.js';
import { decodeRawTransaction, describeTransaction, type DecodedTransaction } from './interceptors/sendRawTransaction.js';
import { checkSignIn, type SignInPolicy } from './interceptors/signIn.js';
import { decodeTypedData, describeTypedData, type DecodedTypedData } from './interceptors/signTypedData.js';
import {
  errorResponse,
  HELD_FOR_APPROVAL_CODE,
  METHOD_NOT_FOUND_CODE,
  parseRequest,
  RpcError,
  type JsonRpcRequest,
  type JsonRpcResponse,
} from './jsonrpc.js';
import { errorMessage, log } from './logger.js';
import type { InterceptedRequest, PolicyResult } from './policy.js';
import type { ManagedSigning } from './signer/managed.js';
import type { AuditSink, AuditVerdict } from './store/auditLog.js';

/**
 * Methods proxied straight through. The four required ones come first; the rest are the
 * reads that viem/ethers clients make while building and tracking a transaction.
 * Anything not listed here or intercepted below is rejected.
 */
export const READ_ONLY_METHODS: ReadonlySet<string> = new Set([
  'eth_call',
  'eth_getBalance',
  'eth_blockNumber',
  'eth_estimateGas',
  // supporting reads
  'eth_chainId',
  'net_version',
  'eth_gasPrice',
  'eth_maxPriorityFeePerGas',
  'eth_feeHistory',
  'eth_getTransactionCount',
  'eth_getCode',
  'eth_getStorageAt',
  'eth_getBlockByNumber',
  'eth_getBlockByHash',
  'eth_getTransactionByHash',
  'eth_getTransactionReceipt',
  'eth_getLogs',
]);

export const FROZEN_MESSAGE = 'BLOCK_CRITICAL: Agent frozen by owner';
export const INTERCEPTED_METHODS: ReadonlySet<string> = new Set(['eth_sendRawTransaction', 'eth_sendTransaction', 'eth_signTypedData_v4']);
/** Raw-message and sign-only methods: never served, in either mode (they can authorise anything off-chain). */
export const REFUSED_SIGNING_METHODS: ReadonlySet<string> = new Set([
  'eth_sign',
  'personal_sign',
  'eth_signTransaction',
  'eth_signTypedData',
  'eth_signTypedData_v3',
]);
export const MANAGED_KEY_MESSAGE = "This agent's key is held by the firewall: send unsigned requests with eth_sendTransaction";
/** Signing/broadcast calls allowed per JSON-RPC batch (each one can trigger a paid simulation). */
export const MAX_INTERCEPTED_PER_BATCH = 1;

export interface RpcHandlerDeps {
  authorizeHeld?: import('./engine/policyEngine.js').PolicyEngine['authorizeHeld'];
  journal?: Pick<import('./store/stores.js').SqliteSpendStore, 'beforeSubmit' | 'submitted' | 'beforeSign' | 'assertActive' | 'instruction'>;
  hasAgentToken?: (agentId: string) => boolean;
  evaluatePolicy(request: InterceptedRequest): Promise<PolicyResult>;
  forward(request: JsonRpcRequest): Promise<JsonRpcResponse>;
  breaker: CircuitBreaker;
  approvals: ApprovalService;
  maxBatchSize: number;
  /** Rejects every call for agentIds without a policy (no open relay, bounded per-agent state). */
  isKnownAgent?: (agentId: string) => boolean;
  /** Per-agent bearer-token check; called with the token from the HTTP request (or null). */
  authenticate?: (agentId: string, token: string | null) => boolean;
  /** Limits signing/broadcast calls per agent. */
  rateLimiter?: { take(key: string): boolean };
  /** Re-simulates a held request right before broadcast; returns a blocking reason or null. */
  revalidate?: (request: InterceptedRequest) => Promise<string | null>;
  /** Injectable for tests; default: viem-based decoders. */
  decodeTransaction?: (params: unknown) => Promise<DecodedTransaction>;
  decodeTypedData?: (params: unknown) => DecodedTypedData;
  /** Key isolation: agents whose key the firewall holds (see src/signer/managed.ts). */
  managed?: ManagedSigning;
  /** Sign-In with Ethereum settings per agent; agents without signInDomains keep personal_sign refused. */
  signIn?: (agentId: string) => SignInPolicy | null;
  /** Audit trail (dashboard activity feed). */
  audit?: AuditSink;
  /** Mandates: lets the agent read its tasks and hand in owner-signed ones (holdfast_* methods). */
  mandates?: MandateService;
  /** The agent's mandate mode, for holdfast_mandates. */
  mandateMode?: (agentId: string) => 'off' | 'optional' | 'required' | null;
}

const usd = (n: number): string => `$${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

/** "erc20.transfer · $1,000.82", "sign Permit (USD Coin)", "native transfer · $50.00" */
function auditTitle(intercepted: InterceptedRequest, result: PolicyResult): string {
  const action =
    result.calls.length > 0
      ? result.calls.join(', ')
      : intercepted.kind === 'typedData'
        ? `sign ${intercepted.primaryType}${intercepted.domainName ? ` (${intercepted.domainName})` : ''}`
        : intercepted.data === '0x'
          ? 'native transfer'
          : 'contract call';
  return result.txUsd !== null ? `${action} · ${usd(result.txUsd)}` : action;
}

/** How a gated request is completed: forwarded verbatim (default) or signed by the firewall. */
interface Completion {
  forward: (executionId?: string) => Promise<JsonRpcResponse>;
  hold: Partial<Pick<HoldInput, 'dedupeKey' | 'txHash' | 'execute' | 'signing' | 'journaled'>>;
}

export interface RpcHandler {
  /** Handles one parsed JSON body (single call or batch) for an agent. */
  handle(body: unknown, agentId: string, authToken?: string | null): Promise<JsonRpcResponse | JsonRpcResponse[]>;
}

export function createRpcHandler(deps: RpcHandlerDeps): RpcHandler {
  const decodeTx = deps.decodeTransaction ?? decodeRawTransaction;
  const decodeTyped = deps.decodeTypedData ?? decodeTypedData;
  const audit = (e: Parameters<AuditSink['record']>[0]): void => deps.audit?.record(e);

  function auditDecision(
    intercepted: InterceptedRequest,
    result: PolicyResult,
    extra: { verdict?: AuditVerdict; reason?: string | null; txHash?: string | null; approvalId?: string | null; outcome?: unknown } = {},
  ): void {
    const blocking = result.findings.filter((f) => f.verdict === result.verdict);
    audit({
      agentId: intercepted.agentId,
      type: 'decision',
      verdict: extra.verdict ?? result.verdict,
      method: intercepted.method,
      title: result.mandate ? `${auditTitle(intercepted, result)} · task: ${result.mandate.task}` : auditTitle(intercepted, result),
      reason: extra.reason ?? (blocking.length > 0 ? blocking.map((f) => f.message).join('; ') : null),
      txUsd: result.txUsd,
      txHash: extra.txHash ?? null,
      approvalId: extra.approvalId ?? null,
      target: intercepted.to,
      detail: {
        ...(result.inspectionOnly && 'reservationId' in intercepted ? {
          inspectionOnly: true, operation: intercepted.reservationId, exposure: 'unverified',
        } : {}),
        findings: result.findings.map((f) => ({ rule: f.rule, verdict: f.verdict, message: f.message })),
        calls: result.calls,
        simulationSummary: result.simulationSummary,
        dailyTotalUsd: result.dailyTotalUsd,
        chainId: intercepted.chainId,
        from: intercepted.from,
        ...(extra.outcome !== undefined ? { outcome: extra.outcome } : {}),
      },
    });
  }

  function auditRefused(agentId: string, method: string, reason: string, verdict: AuditVerdict = 'REJECT'): void {
    audit({ agentId, type: 'refused', verdict, method, title: `${method} refused`, reason });
  }


  /** For the owner: whether a held request fits one of the agent's tasks. */
  function taskNote(agentId: string, result: PolicyResult): string | null {
    const mode = deps.mandateMode?.(agentId) ?? 'off';
    if (mode === 'off' || mode === null) return null;
    return result.mandate ? `Part of the task "${result.mandate.task}"` : "Not part of any task you've given this agent";
  }
  async function hold(
    request: JsonRpcRequest,
    intercepted: InterceptedRequest,
    result: PolicyResult,
    overrides: Completion['hold'] = {},
  ): Promise<never> {
    const isTx = intercepted.kind === 'transaction';
    const revalidate = deps.revalidate;
    let held: Awaited<ReturnType<ApprovalService['hold']>>;
    try {
      held = await deps.approvals.hold({
        ...(revalidate ? { revalidate: () => revalidate(intercepted) } : {}),
      agentId: intercepted.agentId,
      chainId: intercepted.chainId,
      kind: intercepted.kind,
      request,
      txHash: isTx ? intercepted.hash ?? null : null,
      dedupeKey: isTx
        ? intercepted.hash ?? intercepted.reservationId
        : `typed:${intercepted.digest ?? createHash('sha256').update(JSON.stringify(intercepted.data)).digest('hex')}`,
      from: intercepted.from,
      target: intercepted.to,
      calls: result.calls,
      findings: result.findings,
      txUsd: result.txUsd,
      simulationSummary: result.simulationSummary,
      simulation: result.simulation,
      summary: result.summary ?? [],
      taskNote: taskNote(intercepted.agentId, result),
      ...overrides,
      });
    } catch (err) {
      if (!(err instanceof ApprovalQueueFullError)) throw err;
      log.warn('approval.queue_full', { agentId: intercepted.agentId, reason: err.message });
      auditDecision(intercepted, result, { verdict: 'REJECT', reason: `approval queue full: ${err.message}` });
      throw new RpcError('Too many requests awaiting human approval; this one was rejected', { verdict: 'REJECT', reason: err.message });
    }
    const { approval, notified } = held;
    auditDecision(intercepted, result, { approvalId: approval.approvalId, reason: approval.reason, outcome: { notified } });

    log.warn('policy.held_for_approval', {
      agentId: intercepted.agentId,
      approvalId: approval.approvalId,
      reason: approval.reason,
      notified,
    });

    throw new RpcError(
      'Held for human approval',
      {
        approvalId: approval.approvalId,
        expiresAt: new Date(approval.expiresAt).toISOString(),
        reason: approval.reason,
        simulationSummary: approval.simulationSummary.map((e) => ({ ...e })),
        notified,
        statusUrl: `/v1/rpc/${encodeURIComponent(intercepted.agentId)}/approvals/${approval.approvalId}`,
      },
      HELD_FOR_APPROVAL_CODE,
    );
  }

  async function gateAndForward(request: JsonRpcRequest, intercepted: InterceptedRequest, completion?: Completion): Promise<JsonRpcResponse> {
    const details = intercepted.kind === 'transaction' ? describeTransaction(intercepted) : describeTypedData(intercepted);
    const base = { agentId: intercepted.agentId, method: request.method, requestId: request.id };
    log.info('intercept.received', { ...base, ...details });

    let result: PolicyResult;
    try {
      result = await deps.evaluatePolicy(intercepted);
    } catch (err) {
      log.error('policy.error', { ...base, reason: errorMessage(err) });
      auditRefused(intercepted.agentId, request.method, 'policy evaluation failed; request denied');
      throw new RpcError('Policy evaluation failed; request denied');
    }

    const summary = {
      verdict: result.verdict,
      findings: result.findings.map((f) => ({ rule: f.rule, verdict: f.verdict, message: f.message })),
      calls: result.calls,
      txUsd: result.txUsd,
      dailyTotalUsd: result.dailyTotalUsd,
      simulationSummary: result.simulationSummary.map((e) => ({ ...e })),
      simulation: result.simulation ? { ...result.simulation } : null,
      ...(result.mandate ? { mandate: { ...result.mandate } } : {}),
    };

    switch (result.verdict) {
      case 'BLOCK_CRITICAL':
        log.error('policy.blocked_critical', { ...base, ...summary });
        auditDecision(intercepted, result);
        throw new RpcError('Blocked: pre-execution simulation found a critical problem', summary);
      case 'REJECT':
        log.warn('policy.rejected', { ...base, ...summary });
        auditDecision(intercepted, result);
        throw new RpcError('Request rejected by policy', summary);
      case 'REQUIRE_HUMAN_APPROVAL':
        // Only this verdict is ever queued: REJECT and BLOCK_CRITICAL are final.
        return hold(request, intercepted, result, completion?.hold);
      case 'ALLOW':
        break;
    }

    log.info('policy.allowed', { ...base, ...summary });
    let response: JsonRpcResponse;
    try {
      response = completion ? await completion.forward(result.executionId) : await deps.forward(request);
    } catch (err) {
      auditDecision(intercepted, result, { outcome: { delivered: intercepted.kind === 'transaction' ? null : false, error: errorMessage(err) } });
      throw err;
    }
    log.info('intercept.forwarded', { ...base, upstreamError: 'error' in response ? response.error : null });
    if ('result' in response) {
      auditDecision(intercepted, result, {
        txHash: intercepted.kind === 'transaction' && typeof response.result === 'string' ? response.result : null,
        outcome: { delivered: true },
      });
    } else {
      auditDecision(intercepted, result, { outcome: { delivered: intercepted.kind === 'transaction' ? null : false, error: response.error.message } });
    }
    return response;
  }

  /**
   * Firewall-held key: fill gas/fees, take the next nonce, sign, then gate the exact signed bytes.
   * A held transaction is not kept signed: on approval it is re-signed with the then-current nonce.
   */
  /** Takes Holdfast's own `holdfast: { maxSpendUsd }` option off an eth_sendTransaction object. */
  function splitHoldfastOptions(params: unknown): { params: unknown; maxSpendUsd?: number; key?: string } {
    if (!Array.isArray(params) || typeof params[0] !== 'object' || params[0] === null || !('holdfast' in params[0])) return { params };
    const { holdfast, ...tx } = params[0] as Record<string, unknown>;
    const opts = (typeof holdfast === 'object' && holdfast !== null ? holdfast : {}) as Record<string, unknown>;
    const extra = Object.keys(opts).filter((k) => k !== 'maxSpendUsd' && k !== 'idempotencyKey');
    if (extra.length > 0) throw new RpcError(`eth_sendTransaction: unsupported holdfast option "${extra[0]}"`, { field: 'holdfast' });
    const key = opts.idempotencyKey;
    if (key !== undefined && (typeof key !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(key))) {
      throw new RpcError('Invalid holdfast.idempotencyKey');
    }
    const max = opts.maxSpendUsd;
    if (max !== undefined && (typeof max !== 'number' || !Number.isFinite(max) || max < 0 || max > 1e12)) {
      throw new RpcError('eth_sendTransaction: holdfast.maxSpendUsd must be a non-negative number of dollars', { field: 'holdfast.maxSpendUsd' });
    }
    return { params: [tx, ...params.slice(1)], ...(key ? { key } : {}), ...(typeof max === 'number' ? { maxSpendUsd: max } : {}) };
  }

  async function managedSend(m: ManagedSigning, request: JsonRpcRequest, agentId: string): Promise<JsonRpcResponse> {
    const { params, maxSpendUsd, key } = splitHoldfastOptions(request.params);
    if (key && (!deps.journal || !deps.hasAgentToken?.(agentId) || !deps.authenticate)) {
      throw new RpcError('Business idempotency requires authenticated journaled execution');
    }
    const fields = Object.freeze(await m.prepare(agentId, params));
    const from = m.address(agentId);
    const submit = async (nonce: number, executionId?: string, reservation?: string) => {
      if (executionId && (!deps.journal || !reservation)) throw new RpcError('Execution journal unavailable');
      if (executionId && reservation) deps.journal!.beforeSign(agentId, executionId, reservation);
      const raw = await m.signTransaction(agentId, fields, nonce);
      try {
        const signed = parseTransaction(raw);
        if (signed.type !== 'eip1559' || !signed.r || !signed.s || signed.yParity === undefined) {
          throw new Error('Missing EIP-1559 signature');
        }
        const expected = serializeTransaction(
          { type: 'eip1559', ...fields, nonce },
          { r: signed.r, s: signed.s, yParity: signed.yParity },
        );
        const sender = await recoverTransactionAddress({ serializedTransaction: expected });
        if (expected !== raw.toLowerCase() || sender.toLowerCase() !== from.toLowerCase()) {
          throw new Error('Envelope mismatch');
        }
      } catch {
        // Never propagate parser errors containing signer output.
        throw new RpcError('Signed transaction differs from the authorized operation or is invalid');
      }
      const hash = keccak256(raw);
      deps.journal?.assertActive(agentId);
      if (executionId && reservation) deps.journal!.beforeSubmit(executionId, reservation, hash);
      const response = await m.broadcast(agentId, request.id, raw, nonce);
      if (executionId && 'result' in response) deps.journal!.submitted(executionId, hash);
      return response;
    };
    return m.exclusive(agentId, async () => {
      const instruction = key ? Object.freeze({
        key: createHash('sha256').update(key).digest('hex'),
        digest: createHash('sha256').update(JSON.stringify([
          serializeTransaction({ type: 'eip1559', ...fields, nonce: 0 }), maxSpendUsd ?? null,
        ])).digest('hex'),
      }) : undefined;
      if (instruction) {
        const prior = deps.journal!.instruction(agentId, from.toLowerCase(), fields.chainId, instruction.key);
        if (prior) throw new RpcError(prior.instruction_digest === instruction.digest
          ? 'Instruction already authorized. Check execution status.' : 'Idempotency key conflicts with another operation',
          { executionId: String(prior.id), status: String(prior.status) });
      }
      const nonce = await m.reserveNonce(agentId);
      const digest = keccak256(serializeTransaction({ type: 'eip1559', ...fields, nonce }));
      const intercepted: InterceptedRequest = Object.freeze({
        agentId,
        method: 'eth_sendTransaction',
        requestId: request.id,
        ...fields,
        ...(instruction ? { instruction } : {}),
        kind: 'transaction',
        type: 'eip1559',
        from, nonce, gasPrice: null, authorizationCount: 0, blobCount: 0,
        reservationId: `managed:${from.toLowerCase()}:${digest}`,
        ...(maxSpendUsd !== undefined ? { expectMaxSpendUsd: maxSpendUsd } : {}),
      } as const);
      // An agent retrying the same intent gets the same approval, whatever fees were current.
      const intent = JSON.stringify([fields.chainId, fields.to.toLowerCase(), fields.value.toString(), fields.data, instruction]);
      return gateAndForward(request, intercepted, {
        forward: (id) => {
          if (deps.journal && !id) throw new RpcError('Missing managed authorization');
          return submit(nonce, id, intercepted.reservationId);
        },
        hold: {
          dedupeKey: `managed-tx:${createHash('sha256').update(intent).digest('hex')}`,
          txHash: null,
          signing: 'firewall',
          // Exactly the approved fields; only the nonce is (re)assigned at broadcast time.
          journaled: !!deps.journal,
          execute: (owner) =>
            m.exclusive(agentId, async () => {
              const n = await m.reserveNonce(agentId);
              if (!deps.journal) return submit(n);
              if (!deps.authorizeHeld) throw new RpcError('Approval verification unavailable');
              const next = keccak256(serializeTransaction({ type: 'eip1559', ...fields, nonce: n }));
              const reservation = `managed:${from.toLowerCase()}:${next}`;
              const id = await deps.authorizeHeld(intercepted, n, reservation, owner);
              return submit(n, id, reservation);
            }),
        },
      });
    });
  }

  async function managedSignTypedData(m: ManagedSigning, request: JsonRpcRequest, agentId: string): Promise<JsonRpcResponse> {
    const typedData = decodeTyped(request.params);
    const sign = async (): Promise<JsonRpcResponse> => {
      deps.journal?.assertActive(agentId);
      return { jsonrpc: '2.0', id: request.id, result: await m.signTypedData(agentId, typedData.data) };
    };
    return gateAndForward(
      request,
      { agentId, method: 'eth_signTypedData_v4', requestId: request.id, ...typedData },
      { forward: sign, hold: { signing: 'firewall', execute: sign } },
    );
  }

  async function managedSignIn(m: ManagedSigning, request: JsonRpcRequest, agentId: string, policy: SignInPolicy): Promise<JsonRpcResponse> {
    const check = checkSignIn(request.params, policy);
    if (!check.ok) {
      log.warn('signin.refused', { agentId, reason: check.reason });
      auditRefused(agentId, 'personal_sign', check.reason);
      throw new RpcError(`personal_sign refused: ${check.reason}`, { method: 'personal_sign', verdict: 'REJECT', reason: check.reason });
    }
    deps.journal?.assertActive(agentId);
    const signature = await m.signMessage(agentId, check.text);
    log.info('signin.signed', { agentId, domain: check.message.domain });
    audit({
      agentId,
      type: 'decision',
      verdict: 'ALLOW',
      method: 'personal_sign',
      title: `Sign-in to ${check.message.domain}`,
      reason: `EIP-4361 sign-in, nonce ${check.message.nonce}`,
      target: null,
    });
    return { jsonrpc: '2.0', id: request.id, result: signature };
  }

  /**
   * holdfast_mandates: the agent's active tasks, so it knows what it may do right now.
   * holdfast_submitMandate [{ mandate, signature }]: a task the owner signed, handed in by the agent.
   */
  async function mandateMethod(request: JsonRpcRequest, agentId: string): Promise<JsonRpcResponse> {
    if (!deps.mandates) throw new RpcError('mandates are not available on this proxy', { method: request.method });
    if (request.method === 'holdfast_mandates') {
      return { jsonrpc: '2.0', id: request.id, result: { mode: deps.mandateMode?.(agentId) ?? 'off', mandates: deps.mandates.list(agentId, true) ?? [] } };
    }
    if (deps.rateLimiter && !deps.rateLimiter.take(agentId)) throw new RpcError('Rate limit exceeded for signing/broadcast calls', { agentId });
    const arg = Array.isArray(request.params) ? request.params[0] : undefined;
    if (typeof arg !== 'object' || arg === null || !('mandate' in arg) || !('signature' in arg)) {
      throw new RpcError('holdfast_submitMandate expects [{ mandate, signature }]', { method: request.method });
    }
    const { mandate, signature } = arg as { mandate: unknown; signature: unknown };
    const outcome = await deps.mandates.submitSigned(agentId, mandate, signature);
    if (!outcome.ok) {
      auditRefused(agentId, request.method, `signed mandate refused: ${outcome.error}`);
      throw new RpcError(`mandate refused: ${outcome.error}`, { method: request.method });
    }
    return { jsonrpc: '2.0', id: request.id, result: outcome.mandate };
  }

  async function handleCall(raw: unknown, agentId: string, frozen: FreezeRecord | null): Promise<JsonRpcResponse> {
    const parsed = parseRequest(raw);
    if (!parsed.ok) return parsed.response;
    const request = parsed.request;

    // Circuit breaker: a frozen agent can't do anything, reads included.
    if (frozen) {
      if (INTERCEPTED_METHODS.has(request.method)) auditRefused(agentId, request.method, 'agent is frozen', 'BLOCK_CRITICAL');
      return errorResponse(request.id, FROZEN_MESSAGE, {
        verdict: 'BLOCK_CRITICAL',
        agentId,
        frozenAt: frozen.frozenAt,
        reason: frozen.reason,
      });
    }

    try {
      if (READ_ONLY_METHODS.has(request.method)) {
        return await deps.forward(request);
      }
      if (request.method === 'holdfast_mandates' || request.method === 'holdfast_submitMandate') {
        return await mandateMethod(request, agentId);
      }
      if ((INTERCEPTED_METHODS.has(request.method) || request.method === 'personal_sign') && deps.rateLimiter && !deps.rateLimiter.take(agentId)) {
        log.warn('rate_limit.exceeded', { agentId, method: request.method });
        auditRefused(agentId, request.method, 'rate limit exceeded for signing/broadcast calls');
        throw new RpcError('Rate limit exceeded for signing/broadcast calls', { agentId });
      }
      const managed = deps.managed?.isManaged(agentId) ? deps.managed : null;
      // The one exception to the raw-message ban: a strictly checked sign-in to a listed site.
      if (request.method === 'personal_sign' && managed) {
        const signIn = deps.signIn?.(agentId) ?? null;
        if (signIn && signIn.domains.size > 0) return await managedSignIn(managed, request, agentId, signIn);
      }
      if (REFUSED_SIGNING_METHODS.has(request.method)) {
        log.warn('method.refused_signing', { agentId, method: request.method });
        auditRefused(agentId, request.method, 'raw-message and sign-only methods are never served');
        throw new RpcError(`${request.method} is disabled: only policy-checked transactions and EIP-712 requests are signed`, { method: request.method });
      }
      if (request.method === 'eth_accounts' || request.method === 'eth_requestAccounts') {
        return { jsonrpc: '2.0', id: request.id, result: managed ? [managed.address(agentId)] : [] };
      }
      if (managed) {
        if (request.method === 'eth_sendTransaction') return await managedSend(managed, request, agentId);
        if (request.method === 'eth_signTypedData_v4') return await managedSignTypedData(managed, request, agentId);
        if (request.method === 'eth_sendRawTransaction') {
          log.warn('method.raw_tx_for_managed_agent', { agentId });
          auditRefused(agentId, request.method, 'agent has no key: a self-signed transaction was refused (possible bypass attempt)');
          throw new RpcError(MANAGED_KEY_MESSAGE, { method: request.method });
        }
      } else if (request.method === 'eth_sendTransaction') {
        throw new RpcError('This agent signs its own transactions: use eth_sendRawTransaction (or configure a firewall-held key)', {
          method: request.method,
        });
      }
      if (request.method === 'eth_sendRawTransaction') {
        const tx = await decodeTx(request.params);
        return await gateAndForward(request, { agentId, method: 'eth_sendRawTransaction', requestId: request.id, ...tx });
      }
      if (request.method === 'eth_signTypedData_v4') {
        const typedData = decodeTyped(request.params);
        // Forward exactly what was evaluated (re-serialised): no parser differentials such as
        // duplicate JSON keys or extra top-level fields can reach the signer.
        const [signer, original] = request.params as [unknown, unknown];
        const canonical: JsonRpcRequest = {
          ...request,
          params: [signer, typeof original === 'string' ? JSON.stringify(typedData.data) : typedData.data],
        };
        return await gateAndForward(canonical, { agentId, method: 'eth_signTypedData_v4', requestId: request.id, ...typedData });
      }
      log.warn('method.rejected', { agentId, method: request.method });
      // The standard "method not found" code, so clients that probe optional methods (viem tries
      // eth_fillTransaction before building a transaction itself) fall back instead of failing.
      throw new RpcError('Method not allowed by proxy', { method: request.method }, METHOD_NOT_FOUND_CODE);
    } catch (err) {
      if (err instanceof RpcError) return errorResponse(request.id, err.message, err.data, err.code);
      log.error('internal.error', { agentId, method: request.method, reason: errorMessage(err) });
      return errorResponse(request.id, 'Internal proxy error');
    }
  }

  /** Same error for every call in the body, echoing each call's id. */
  function rejectAll(body: unknown, message: string, data?: Record<string, string>): JsonRpcResponse | JsonRpcResponse[] {
    const one = (raw: unknown): JsonRpcResponse => {
      const parsed = parseRequest(raw);
      return parsed.ok ? errorResponse(parsed.request.id, message, data) : parsed.response;
    };
    return Array.isArray(body) ? body.slice(0, deps.maxBatchSize).map(one) : one(body);
  }

  const isIntercepted = (raw: unknown): boolean =>
    typeof raw === 'object' && raw !== null && INTERCEPTED_METHODS.has(String((raw as { method?: unknown }).method));

  return {
    async handle(body, agentId, authToken = null) {
      if (deps.isKnownAgent && !deps.isKnownAgent(agentId)) {
        log.warn('agent.unknown', { agentId });
        return rejectAll(body, 'Unknown agent', { agentId });
      }
      if (deps.authenticate && !deps.authenticate(agentId, authToken)) {
        log.warn('agent.unauthenticated', { agentId });
        return rejectAll(body, 'Unauthorized: missing or invalid agent token', { agentId });
      }

      const frozen = await deps.breaker.isFrozen(agentId);
      if (frozen) log.warn('agent.frozen_call_blocked', { agentId });

      if (Array.isArray(body)) {
        if (body.length === 0) return errorResponse(null, 'Invalid request: empty batch');
        if (body.length > deps.maxBatchSize) {
          return errorResponse(null, `Batch too large: maximum is ${deps.maxBatchSize} calls`);
        }
        let interceptedSeen = 0;
        return Promise.all(
          body.map((item: unknown) => {
            if (!frozen && isIntercepted(item) && ++interceptedSeen > MAX_INTERCEPTED_PER_BATCH) {
              const parsed = parseRequest(item);
              return errorResponse(
                parsed.ok ? parsed.request.id : null,
                `At most ${MAX_INTERCEPTED_PER_BATCH} signing/broadcast call per batch`,
              );
            }
            return handleCall(item, agentId, frozen);
          }),
        );
      }
      return handleCall(body, agentId, frozen);
    },
  };
}
