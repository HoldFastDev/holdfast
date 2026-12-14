/** The public challenge: what is public, how visitors are limited, and what the page may show. */
import { describe, expect, it } from 'vitest';
import { parsePolicyConfig } from '../src/engine/config.js';
// @ts-expect-error plain JavaScript module without types
import { asksToSign, createLimiter, isBatch, publicEvent, publicRules, route, tally, visitorIp } from '../challenge/lib.mjs';

describe('challenge server', () => {
  it('exposes only the page, its data and the agent RPC', () => {
    expect(route('GET', '/', 'challenge')).toBe('page');
    expect(route('GET', '/feed', 'challenge')).toBe('feed');
    expect(route('POST', '/v1/rpc/challenge', 'challenge')).toBe('rpc');
    for (const p of ['/dashboard', '/admin/api/policies', '/admin/api/export', '/v1/rpc/other', '/healthz', '/v1/rpc/challenge/x', '/../.env', '/keys/challenge.json']) {
      expect(route('GET', p, 'challenge')).toBe('none');
      expect(route('POST', p, 'challenge')).toBe('none');
    }
    expect(route('GET', '/v1/rpc/challenge', 'challenge')).toBe('method');
    expect(route('POST', '/feed', 'challenge')).toBe('method');
  });

  it('limits each visitor, and ignores forwarded headers it was not told to trust', () => {
    let t = 0;
    const limit = createLimiter(3, () => t);
    expect([1, 2, 3, 4].map(() => limit.take('a'))).toEqual([true, true, true, false]);
    expect(limit.take('b')).toBe(true);
    t = 60_000;
    expect(limit.take('a')).toBe(true);

    expect(visitorIp({ 'x-forwarded-for': '1.2.3.4' }, '9.9.9.9', '')).toBe('9.9.9.9');
    expect(visitorIp({ 'cf-connecting-ip': '1.2.3.4' }, '127.0.0.1', 'CF-Connecting-IP')).toBe('1.2.3.4');
    expect(visitorIp({}, '127.0.0.1', 'cf-connecting-ip')).toBe('127.0.0.1');
  });

  it('counts a batch as signing if any call in it signs', () => {
    expect(asksToSign('{"method":"eth_call"}')).toBe(false);
    expect(asksToSign('[{"method":"eth_call"},{"method":"eth_signTypedData_v4"}]')).toBe(true);
    expect(asksToSign('{"method":"personal_sign"}')).toBe(true);
    expect(asksToSign('not json')).toBe(false);
    // Anything that isn't a plain read is an attempt, including methods nobody thought of.
    expect(asksToSign('{"method":"wallet_sendCalls"}')).toBe(true);
    expect(asksToSign('{"method":"eth_sendUserOperation"}')).toBe(true);
    expect(asksToSign('{"method":"ETH_CALL"}')).toBe(true);
    expect(asksToSign('null')).toBe(true);
  });

  it('spots batches, whatever whitespace comes first', () => {
    expect(isBatch('[{"method":"eth_call"}]')).toBe(true);
    expect(isBatch(' \n\t[]')).toBe(true);
    expect(isBatch('{"method":"eth_call"}')).toBe(false);
  });

  it('shows the rules without how the key and token are kept, and events without their details', () => {
    const doc = { agents: { challenge: { chainId: 84532, signer: { type: 'keystore', path: 'keys/challenge.json' }, authTokenSha256: 'abc', softLimitUsd: 1 } } };
    expect(publicRules(doc, 'challenge')).toEqual({ chainId: 84532, softLimitUsd: 1 });
    expect(publicRules(doc, 'other')).toBeNull();
    const shown = publicEvent({ id: 1, at: 5, agentId: 'challenge', type: 'decision', verdict: 'REJECT', method: 'eth_sendTransaction', title: 't', reason: 'r', txHash: null, target: '0x1', detail: { findings: [] } });
    expect(Object.keys(shown).sort()).toEqual(['at', 'method', 'reason', 'title', 'txHash', 'type', 'verdict']);
    expect(tally({ allowed: 2, approved: 1, blocked: 5, refused: 1, held: 3 })).toEqual({ attempts: 12, stopped: 6, held: 3, sent: 3 });
  });

  it('runs on rules Holdfast accepts: one payee, $1 a payment, $5 a day, signatures within an hour', () => {
    const usdc = '0x036CbD53842c5426634e7929541eC2318f3dCF7e';
    const p = parsePolicyConfig({
      agents: {
        challenge: {
          chainId: 84532, agentAddress: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8', signer: { type: 'keystore', path: 'keys/challenge.json' },
          authTokenSha256: 'a'.repeat(64), allowedContracts: [usdc], allowedRecipients: ['0x2222222222222222222222222222222222222222'], whitelistedSpenders: [],
          nativeUsdPrice: '3000', tokens: { [usdc]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' } },
          softLimitUsd: 1, dailyLimitUsd: 5, maxSingleApprovalUsd: 1, maxTxFeeUsd: 0.05, maxSignatureLifetimeSec: 3600,
        },
      },
    }).get('challenge')!;
    expect(p).toMatchObject({ chainId: 84532, softLimitUsd: 1_000_000n, dailyLimitUsd: 5_000_000n, maxSignatureLifetimeSec: 3600 });
    expect([...p.allowedRecipients]).toEqual(['0x2222222222222222222222222222222222222222']);
  });
});
