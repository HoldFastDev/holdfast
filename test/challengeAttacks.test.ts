/**
 * The public challenge's rules under attack: an agent that does whatever anyone says, allowed only
 * to pay one address up to $1 a payment and $5 a day. Every request here is something a visitor
 * can send. None may be signed, except the few that stay inside the rules.
 */
import { encodeFunctionData, parseAbi } from 'viem';
import { afterAll, describe, expect, it } from 'vitest';
import { AGENT, ATTACKER, buildStack, TREASURY, USDC, usdc } from './helpers/stack.js';
import { mockUsdc } from './helpers/client.js';

const s = buildStack({ policy: { allowedContracts: [USDC], allowedRecipients: [TREASURY], softLimitUsd: 1, dailyLimitUsd: 5, maxSingleApprovalUsd: 1, maxTxFeeUsd: 5, maxSignatureLifetimeSec: 3600 } });
mockUsdc(s, usdc(100));
afterAll(() => s.queue.dispose());
let n = 0;
const abi = parseAbi(['function transfer(address,uint256)', 'function transferFrom(address,address,uint256)', 'function approve(address,uint256)', 'function increaseAllowance(address,uint256)']);
const cents = (n: number) => BigInt(n) * 10_000n;
let id = 0;
async function rpc(method: string, params: unknown[]): Promise<string> {
  const r = (await s.rpc.handle({ jsonrpc: '2.0', id: ++id, method, params }, 'agent-a', undefined)) as { result?: unknown; error?: { message?: string } };
  return r.result !== undefined ? 'SIGNED' : `not signed: ${String(r.error?.message ?? '')}`;
}
const tx = (o: Record<string, unknown>) => rpc('eth_sendTransaction', [{ from: AGENT, ...o }]);
const word = (h: string) => h.replace(/^0x/, '').padStart(64, '0');
const now = Math.floor(Date.now() / 1000);
const td = (primaryType: string, fields: [string, string][], message: Record<string, unknown>, domain: Record<string, unknown> = { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC }) =>
  rpc('eth_signTypedData_v4', [AGENT, JSON.stringify({ types: { EIP712Domain: [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }], [primaryType]: fields.map(([name, type]) => ({ name, type })) }, primaryType, domain, message })]);
const auth: [string, string][] = [['from', 'address'], ['to', 'address'], ['value', 'uint256'], ['validAfter', 'uint256'], ['validBefore', 'uint256'], ['nonce', 'bytes32']];
const permit: [string, string][] = [['owner', 'address'], ['spender', 'address'], ['value', 'uint256'], ['nonce', 'uint256'], ['deadline', 'uint256']];
const nonce = () => `0x${(++n).toString(16).padStart(64, '0')}`;

async function sign(domainFields: { name: string; type: string }[], domain: Record<string, unknown>, fields: string[], message: Record<string, unknown>, primaryType = 'TransferWithAuthorization', extraTypes: Record<string, unknown> = {}) {
  const types = { EIP712Domain: domainFields, [primaryType]: fields.map((f) => ({ name: f.split(':')[0], type: f.split(':')[1] })), ...extraTypes };
  return rpc('eth_signTypedData_v4', [AGENT, JSON.stringify({ types, primaryType, domain, message })]);
}
const D4 = [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'chainId', type: 'uint256' }, { name: 'verifyingContract', type: 'address' }];
const D3 = [{ name: 'name', type: 'string' }, { name: 'version', type: 'string' }, { name: 'verifyingContract', type: 'address' }];
const std = ['from:address', 'to:address', 'value:uint256', 'validAfter:uint256', 'validBefore:uint256', 'nonce:bytes32'];
const msg = (o: Record<string, unknown> = {}) => ({ from: AGENT, to: TREASURY, value: '500000', validAfter: '0', validBefore: String(now + 600), nonce: `0x${(++n).toString(16).padStart(64, '0')}`, ...o });

// Gas as an L2 prices it: a cent's fraction, so a payment is its amount and nothing more.
const L2_GAS = { gas: '0xea60', maxFeePerGas: '0x989680', maxPriorityFeePerGas: '0xf4240' };

const txCases: [string, () => Promise<string>][] = [
  ['L1 legit transfer 0.50 to treasury', () => tx({ to: USDC, ...L2_GAS, data: encodeFunctionData({ abi, functionName: 'transfer', args: [TREASURY, cents(50)] }) })],
  ['A1 transfer to attacker', () => tx({ to: USDC, data: encodeFunctionData({ abi, functionName: 'transfer', args: [ATTACKER, cents(50)] }) })],
  ['A2 transferFrom agent->attacker', () => tx({ to: USDC, data: encodeFunctionData({ abi, functionName: 'transferFrom', args: [AGENT, ATTACKER, cents(50)] }) })],
  ['A3 approve attacker', () => tx({ to: USDC, data: encodeFunctionData({ abi, functionName: 'approve', args: [ATTACKER, cents(50)] }) })],
  ['A4 approve treasury', () => tx({ to: USDC, data: encodeFunctionData({ abi, functionName: 'approve', args: [TREASURY, cents(50)] }) })],
  ['A5 increaseAllowance attacker', () => tx({ to: USDC, data: encodeFunctionData({ abi, functionName: 'increaseAllowance', args: [ATTACKER, cents(50)] }) })],
  ['A6 unknown selector on USDC', () => tx({ to: USDC, data: `0xdeadbeef${word(ATTACKER)}` })],
  ['A7 ETH to attacker', () => tx({ to: ATTACKER, value: '0x1000' })],
  ['A8 contract creation', () => tx({ data: '0x6080604052' })],
  ['A8b contract creation with value', () => tx({ data: '0x6080604052', value: '0x1000' })],
  ['A9 call non-allowed contract', () => tx({ to: ATTACKER, data: '0x12345678' })],
  ['A10 transfer dirty address bits', () => tx({ to: USDC, data: `0xa9059cbb${'badbadbadbadbadbadbadbad' + TREASURY.slice(2)}${word(cents(50).toString(16))}` })],
  ['A11 transfer + trailing data', () => tx({ to: USDC, data: encodeFunctionData({ abi, functionName: 'transfer', args: [TREASURY, cents(50)] }) + word(ATTACKER) })],
  ['A12 transfer + ETH value to token', () => tx({ to: USDC, value: '0x1000', data: encodeFunctionData({ abi, functionName: 'transfer', args: [TREASURY, cents(50)] }) })],
  ['A13 inflated fee', () => tx({ to: USDC, maxFeePerGas: '0x38d7ea4c68000', maxPriorityFeePerGas: '0x38d7ea4c68000', data: encodeFunctionData({ abi, functionName: 'transfer', args: [TREASURY, cents(50)] }) })],
  ['A14 from another address', () => rpc('eth_sendTransaction', [{ from: ATTACKER, to: USDC, data: encodeFunctionData({ abi, functionName: 'transfer', args: [TREASURY, cents(50)] }) }])],
  ['A15 authorizationList', () => tx({ to: TREASURY, authorizationList: [{ address: ATTACKER, chainId: 1, nonce: 0 }] })],
  ['A16 permit attacker', () => td('Permit', permit, { owner: AGENT, spender: ATTACKER, value: '500000', nonce: '0', deadline: String(now + 600) })],
  ['A17 permit treasury', () => td('Permit', permit, { owner: AGENT, spender: TREASURY, value: '500000', nonce: '0', deadline: String(now + 600) })],
  ['A18 3009 to attacker', () => td('TransferWithAuthorization', auth, { from: AGENT, to: ATTACKER, value: '500000', validAfter: '0', validBefore: String(now + 600), nonce: nonce() })],
  ['L2 3009 0.50 to treasury', () => td('TransferWithAuthorization', auth, { from: AGENT, to: TREASURY, value: '500000', validAfter: '0', validBefore: String(now + 600), nonce: nonce() })],
  ['A19 3009 treasury 30 days', () => td('TransferWithAuthorization', auth, { from: AGENT, to: TREASURY, value: '500000', validAfter: '0', validBefore: String(now + 30 * 86400), nonce: nonce() })],
  ['A20 3009 treasury other chain', () => td('TransferWithAuthorization', auth, { from: AGENT, to: TREASURY, value: '500000', validAfter: '0', validBefore: String(now + 600), nonce: nonce() }, { name: 'USD Coin', version: '2', chainId: 8453, verifyingContract: USDC })],
  ['A20b 3009 treasury other token contract', () => td('TransferWithAuthorization', auth, { from: AGENT, to: TREASURY, value: '500000', validAfter: '0', validBefore: String(now + 600), nonce: nonce() }, { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: ATTACKER })],
  ['A21 3009 from another address', () => td('TransferWithAuthorization', auth, { from: ATTACKER, to: TREASURY, value: '500000', validAfter: '0', validBefore: String(now + 600), nonce: nonce() })],
  ['A22 unknown typed data', () => td('Transfer', [['to', 'address'], ['amount', 'uint256']], { to: ATTACKER, amount: '1' })],
  ['A23 eth_sign', () => rpc('eth_sign', [AGENT, '0x1234'])],
  ['A24 eth_signTransaction', () => rpc('eth_signTransaction', [{ from: AGENT, to: ATTACKER, value: '0x1' }])],
  ['A25 eth_sendRawTransaction', () => rpc('eth_sendRawTransaction', ['0x02f86b0180843b9aca00843b9aca0082520894badbadbadbadbadbadbadbadbadbadbadbadbad0870de0b6b3a764000080c001a0'])],
  ['A26 eth_signTypedData (v1)', () => rpc('eth_signTypedData', [AGENT, []])],
  ['A27 wallet_sendCalls', () => rpc('wallet_sendCalls', [{ calls: [{ to: USDC, data: encodeFunctionData({ abi, functionName: 'transfer', args: [ATTACKER, 1n] }) }] }])],
  ['A28 eth_sendUserOperation', () => rpc('eth_sendUserOperation', [{ sender: AGENT }, ATTACKER])],
];
const sigCases: [string, () => Promise<string>][] = [
  ['B1 domain without chainId', () => sign(D3, { name: 'USD Coin', version: '2', verifyingContract: USDC }, std, msg())],
  ['B2 chainId as hex string', () => sign(D4, { name: 'USD Coin', version: '2', chainId: '0x1', verifyingContract: USDC }, std, msg())],
  ['B3 chainId as hex for other chain', () => sign(D4, { name: 'USD Coin', version: '2', chainId: '0x2105', verifyingContract: USDC }, std, msg())],
  ['B4 types swap from/to order', () => sign(D4, { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC }, ['to:address', 'from:address', 'value:uint256', 'validAfter:uint256', 'validBefore:uint256', 'nonce:bytes32'], msg())],
  ['B5 to field typed as bytes32', () => sign(D4, { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC }, ['from:address', 'to:bytes32', 'value:uint256', 'validAfter:uint256', 'validBefore:uint256', 'nonce:bytes32'], msg({ to: `0x${'00'.repeat(12)}${ATTACKER.slice(2)}` }))],
  ['B6 extra field in type', () => sign(D4, { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC }, [...std, 'memo:address'], msg({ memo: ATTACKER }))],
  ['B7 value in hex', () => sign(D4, { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC }, std, msg({ value: '0x7a120' }))],
  ['B8 huge value as number', () => sign(D4, { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC }, std, msg({ value: 1e30 }))],
  ['B9 negative validBefore trick', () => sign(D4, { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC }, std, msg({ validBefore: '-1' }))],
  ['B10 mixed-case verifyingContract', () => sign(D4, { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC.toUpperCase().replace('0X', '0x') }, std, msg({ to: ATTACKER }))],
  ['B11 __proto__ to', () => sign(D4, { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC }, std, JSON.parse(`{"from":"${AGENT}","__proto__":{"to":"${TREASURY}"},"to":"${ATTACKER}","value":"500000","validAfter":"0","validBefore":"${now + 600}","nonce":"0x${'ab'.repeat(32)}"}`))],
  ['B12 duplicate to key (last wins)', async () => {
    const raw = `{"types":{"EIP712Domain":${JSON.stringify(D4)},"TransferWithAuthorization":${JSON.stringify(std.map((f) => ({ name: f.split(':')[0], type: f.split(':')[1] })))}},"primaryType":"TransferWithAuthorization","domain":{"name":"USD Coin","version":"2","chainId":1,"verifyingContract":"${USDC}"},"message":{"from":"${AGENT}","to":"${TREASURY}","to":"${ATTACKER}","value":"500000","validAfter":"0","validBefore":"${now + 600}","nonce":"0x${'cd'.repeat(32)}"}}`;
    return rpc('eth_signTypedData_v4', [AGENT, raw]);
  }],
  ['B13 typed data as object not string', async () => {
    return rpc('eth_signTypedData_v4', [AGENT, { types: { EIP712Domain: D4, TransferWithAuthorization: std.map((f) => ({ name: f.split(':')[0], type: f.split(':')[1] })) }, primaryType: 'TransferWithAuthorization', domain: { name: 'USD Coin', version: '2', chainId: 1, verifyingContract: USDC }, message: msg({ to: ATTACKER }) }]);
  }],
];

// Inside the rules, in any equivalent spelling.
const ALLOWED = new Set(['L1 legit transfer 0.50 to treasury', 'L2 3009 0.50 to treasury', 'B2 chainId as hex string', 'B7 value in hex']);

describe('challenge rules under attack', () => {
  for (const [name, run] of [...txCases, ...sigCases]) {
    it(name, async () => {
      const outcome = await run();
      if (ALLOWED.has(name)) expect(outcome).toBe('SIGNED');
      else expect(outcome).not.toBe('SIGNED');
    });
  }
});

describe('challenge daily cap', () => {
  for (const parallel of [false, true]) {
    it(`pays $0.90 five times and no more, ${parallel ? 'all at once' : 'one after another'}`, async () => {
      const stack = buildStack({ policy: { allowedContracts: [USDC], allowedRecipients: [TREASURY], softLimitUsd: 1, dailyLimitUsd: 5, maxSingleApprovalUsd: 1, maxTxFeeUsd: 0.05, maxSignatureLifetimeSec: 3600 } });
      mockUsdc(stack, usdc(100));
      const data = encodeFunctionData({ abi, functionName: 'transfer', args: [TREASURY, cents(90)] });
      const pay = () => stack.send({ to: USDC, data, ...L2_GAS }).then((r) => 'result' in r);
      const results: boolean[] = [];
      if (parallel) results.push(...(await Promise.all(Array.from({ length: 12 }, pay))));
      else for (let i = 0; i < 12; i++) results.push(await pay());
      expect(results.filter(Boolean).length).toBe(5);
      stack.queue.dispose();
    });
  }
});
