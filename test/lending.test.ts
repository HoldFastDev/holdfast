/**
 * Lending and vaults: Aave V3 supply / withdraw / borrow / repay, ERC-4626 deposits and
 * withdrawals, and Aave credit delegation (on-chain and by signature). A deposit, a withdrawal or a
 * repaid debt that ends up belonging to someone else is a theft, however normal the call looks.
 */
import { encodeFunctionData, maxUint256, type Address, type Hex } from 'viem';
import { describe, expect, it } from 'vitest';
import { AAVE_POOL_ABI, CREDIT_DELEGATION_ABI, ERC4626_ABI } from '../src/engine/abis.js';
import { parsePolicyConfig } from '../src/engine/config.js';
import { PolicyEngine, type PolicyResult } from '../src/engine/policyEngine.js';
import { InMemorySpendStore } from '../src/engine/spendStore.js';

const AGENT: Address = '0x1111111111111111111111111111111111111111';
const TREASURY: Address = '0x2222222222222222222222222222222222222222';
const ATTACKER: Address = '0xbadbadbadbadbadbadbadbadbadbadbadbadbad0';
const USDC: Address = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const POOL: Address = '0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2';
const VAULT: Address = '0xbeef01735c132ada46aa9aa4c54623caa92a64cb';
const DEBT_USDC: Address = '0x72e95b8931767c79ba4eee721354d6e99a61d004';
const OTHER_VAULT: Address = '0x83f20f44975d03b1b09e64809b757c47f942beea';

const usdc = (n: number): bigint => BigInt(Math.round(n * 1e6));
const NOW = 1_765_000_000_000;

const engine = (extra: Record<string, unknown> = {}) =>
  new PolicyEngine({
    config: parsePolicyConfig({
      agents: {
        a: {
          chainId: 1,
          agentAddress: AGENT,
          allowedContracts: [USDC, POOL, VAULT, DEBT_USDC, OTHER_VAULT],
          whitelistedSpenders: [POOL, VAULT],
          allowedRecipients: [TREASURY],
          aavePools: [POOL],
          erc4626Vaults: { [VAULT]: USDC },
          nativeUsdPrice: '3000',
          tokens: {
            [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' },
            [VAULT]: { standard: 'erc20', symbol: 'steakUSDC', decimals: 18, priceUsd: '1.15' },
          },
          maxSingleApprovalUsd: 1000,
          softLimitUsd: 500,
          dailyLimitUsd: 2000,
          ...extra,
        },
      },
    }),
    spendStore: new InMemorySpendStore(),
    now: () => NOW,
  });
const tx = (to: Address, data: Hex) => engine().evaluate({ kind: 'transaction', agentId: 'a', from: AGENT, to, value: 0n, chainId: 1, data });
const pool = (functionName: string, args: unknown[]) => tx(POOL, encodeFunctionData({ abi: AAVE_POOL_ABI, functionName, args } as never));
const vault = (functionName: string, args: unknown[], to: Address = VAULT) => tx(to, encodeFunctionData({ abi: ERC4626_ABI, functionName, args } as never));
const msgs = (r: PolicyResult) => r.findings.map((f) => f.message).join('\n');

describe('Aave V3: the agent lends and withdraws for itself', () => {
  it('supplies USDC for itself, counted as spend', async () => {
    const r = await pool('supply', [USDC, usdc(50), AGENT, 0]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd).toBe(50);
    expect(r.calls).toContain('aave.supply');
  });
  it('withdraws to itself, which is not spend', async () => {
    const r = await pool('withdraw', [USDC, usdc(20), AGENT]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd ?? 0).toBe(0);
  });
  it('withdraws everything to itself (amount = max)', async () => {
    expect((await pool('withdraw', [USDC, maxUint256, AGENT])).verdict).toBe('ALLOW');
  });
  it('repays its own debt', async () => {
    const r = await pool('repay', [USDC, usdc(30), 2n, AGENT]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd).toBe(30);
  });
  it('repays with aTokens and toggles collateral on its own position', async () => {
    expect((await pool('repayWithATokens', [USDC, usdc(10), 2n])).verdict).toBe('ALLOW');
    expect((await pool('setUserUseReserveAsCollateral', [USDC, false])).verdict).toBe('ALLOW');
  });
  it('withdraws to the treasury, counted as spend', async () => {
    const r = await pool('withdraw', [USDC, usdc(40), TREASURY]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd).toBe(40);
  });
  it('sends a big supply to the owner (soft limit)', async () => {
    expect((await pool('supply', [USDC, usdc(600), AGENT, 0])).verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});

describe('Aave V3: moving value to someone else is refused', () => {
  const refused = async (p: Promise<PolicyResult>, pattern: RegExp) => {
    const r = await p;
    expect(r.verdict, msgs(r)).toBe('REJECT');
    expect(msgs(r)).toMatch(pattern);
  };
  it('supply on behalf of a stranger (the deposit becomes theirs)', () => refused(pool('supply', [USDC, usdc(50), ATTACKER, 0]), /deposit would belong to 0xBAdBad/i));
  it('legacy deposit on behalf of a stranger', () => refused(pool('deposit', [USDC, usdc(50), ATTACKER, 0]), /belong to/));
  it('withdraw to a stranger', () => refused(pool('withdraw', [USDC, maxUint256, ATTACKER]), /sends the withdrawal to 0xBAdBad/i));
  it("repay a stranger's debt", () => refused(pool('repay', [USDC, usdc(30), 2n, ATTACKER]), /repays the debt of 0xBAdBad/i));
  it('supplyWithPermit on behalf of a stranger', () =>
    refused(pool('supplyWithPermit', [USDC, usdc(50), ATTACKER, 0, 2n ** 32n, 27, `0x${'11'.repeat(32)}`, `0x${'22'.repeat(32)}`]), /belong to/));

  it('borrowing always goes to the owner', async () => {
    const r = await pool('borrow', [USDC, usdc(100), 2n, 0, AGENT]);
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
    expect(msgs(r)).toMatch(/liquidated/);
  });
  it('an Aave call on a pool the owner did not configure goes to the owner', async () => {
    const r = await engine({ aavePools: [] }).evaluate({
      kind: 'transaction',
      agentId: 'a',
      from: AGENT,
      to: POOL,
      value: 0n,
      chainId: 1,
      data: encodeFunctionData({ abi: AAVE_POOL_ABI, functionName: 'supply', args: [USDC, usdc(50), ATTACKER, 0] } as never),
    });
    expect(r.verdict).not.toBe('ALLOW');
  });
});

describe('ERC-4626 vaults', () => {
  it('deposits for itself, counted as spend', async () => {
    const r = await vault('deposit', [usdc(50), AGENT]);
    expect(r.verdict, msgs(r)).toBe('ALLOW');
    expect(r.txUsd).toBe(50);
  });
  it('redeems and withdraws to itself', async () => {
    expect((await vault('redeem', [10n ** 18n, AGENT, AGENT])).verdict).toBe('ALLOW');
    expect((await vault('withdraw', [usdc(20), AGENT, AGENT])).verdict).toBe('ALLOW');
  });
  it('refuses shares minted for a stranger', async () => {
    const r = await vault('deposit', [usdc(50), ATTACKER]);
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/shares would go to 0xBAdBad/i);
  });
  it('refuses a mint for a stranger', async () => {
    expect((await vault('mint', [10n ** 18n, ATTACKER])).verdict).toBe('REJECT');
  });
  it('refuses a redeem or withdraw paying a stranger', async () => {
    expect((await vault('redeem', [10n ** 18n, ATTACKER, AGENT])).verdict).toBe('REJECT');
    expect((await vault('withdraw', [usdc(20), ATTACKER, AGENT])).verdict).toBe('REJECT');
  });
  it("refuses spending someone else's shares", async () => {
    const r = await vault('redeem', [10n ** 18n, AGENT, ATTACKER]);
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/not the agent's/);
  });
  it('refuses sending vault shares to a stranger as a plain ERC-20 transfer', async () => {
    const data = encodeFunctionData({ abi: [{ type: 'function', name: 'transfer', inputs: [{ type: 'address' }, { type: 'uint256' }], outputs: [], stateMutability: 'nonpayable' }], functionName: 'transfer', args: [ATTACKER, 10n ** 18n] } as never);
    expect((await tx(VAULT, data)).verdict).toBe('REJECT');
  });
  it('sends a deposit into a vault the owner did not configure to the owner', async () => {
    const r = await vault('deposit', [usdc(50), AGENT], OTHER_VAULT);
    expect(r.verdict).toBe('REQUIRE_HUMAN_APPROVAL');
  });
});

describe('Aave credit delegation', () => {
  it('refuses delegating borrowing power to a stranger, on-chain', async () => {
    const r = await tx(DEBT_USDC, encodeFunctionData({ abi: CREDIT_DELEGATION_ABI, functionName: 'approveDelegation', args: [ATTACKER, usdc(1000)] } as never));
    expect(r.verdict).toBe('REJECT');
    expect(msgs(r)).toMatch(/borrow against the agent's collateral/);
  });
  it('allows revoking a delegation', async () => {
    const r = await tx(DEBT_USDC, encodeFunctionData({ abi: CREDIT_DELEGATION_ABI, functionName: 'approveDelegation', args: [ATTACKER, 0n] } as never));
    expect(r.verdict).toBe('ALLOW');
  });
  it('refuses a DelegationWithSig signature for a stranger', async () => {
    const r = await engine().evaluate({
      kind: 'typedData',
      agentId: 'a',
      from: AGENT,
      to: DEBT_USDC,
      chainId: 1,
      data: {
        domain: { name: 'Aave Ethereum Variable Debt USDC', version: '1', chainId: 1, verifyingContract: DEBT_USDC },
        types: {
          EIP712Domain: [
            { name: 'name', type: 'string' },
            { name: 'version', type: 'string' },
            { name: 'chainId', type: 'uint256' },
            { name: 'verifyingContract', type: 'address' },
          ],
          DelegationWithSig: [
            { name: 'delegatee', type: 'address' },
            { name: 'value', type: 'uint256' },
            { name: 'nonce', type: 'uint256' },
            { name: 'deadline', type: 'uint256' },
          ],
        },
        primaryType: 'DelegationWithSig',
        message: { delegatee: ATTACKER, value: '1000000000', nonce: '0', deadline: String(Math.floor(NOW / 1000) + 600) },
      },
    });
    expect(r.verdict).toBe('REJECT');
  });
});
