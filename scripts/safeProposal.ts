/** Local feasibility fixture. No RPC, account access or production signatures. */
import assert from 'node:assert/strict';
import { encodeFunctionData, hashTypedData, isAddress, verifyTypedData, zeroAddress, type Address } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { ERC20_ABI } from '../src/engine/abis.js';
import { parsePolicyConfig } from '../src/engine/config.js';
import { parseMandate, type Mandate } from '../src/engine/mandates.js';
import { tryPolicy, TREASURY, USDC } from '../src/cli/try.js';

const safe: Address = '0x3333333333333333333333333333333333333333';
const policy = parsePolicyConfig(tryPolicy(safe)).get('demo-agent')!;
const types = { SafeTx: [
  { name: 'to', type: 'address' }, { name: 'value', type: 'uint256' }, { name: 'data', type: 'bytes' },
  { name: 'operation', type: 'uint8' }, { name: 'safeTxGas', type: 'uint256' }, { name: 'baseGas', type: 'uint256' },
  { name: 'gasPrice', type: 'uint256' }, { name: 'gasToken', type: 'address' },
  { name: 'refundReceiver', type: 'address' }, { name: 'nonce', type: 'uint256' },
] } as const;

// Only this fixture's normalized one-use USDC task is in scope.
function propose(task: Mandate, amount: bigint, nonce: bigint, now: number) {
  const [pay] = task.actions;
  if (task.agentId !== 'demo-agent' || task.actions.length !== 1 || pay?.type !== 'pay' ||
      task.maxUses !== 1 || task.maxUsd !== null || pay.token !== USDC.toLowerCase() ||
      !isAddress(pay.to) || pay.to !== TREASURY.toLowerCase() || task.createdAt > now ||
      task.expiresAt <= now || amount <= 0n || amount > pay.max || nonce < 0n) throw Error('Unsupported proposal');
  const data = encodeFunctionData({ abi: ERC20_ABI, functionName: 'transfer', args: [pay.to, amount] });
  return {
    publishable: false,
    exact: ['chain', 'Safe', 'nonce', 'CALL', 'USDC', 'recipient', 'no refund'],
    conservative: ['one fixed amount within cap'],
    external: ['full policy evaluation', 'mandate consumption', 'rolling spend', 'revocation before signing'],
    unsupported: ['execution expiry', 'revocation of issued signatures'],
    proposal: { domain: { chainId: policy.chainId, verifyingContract: safe }, types, primaryType: 'SafeTx',
      message: { to: USDC, data, value: 0n, operation: 0, safeTxGas: 0n, baseGas: 0n, gasPrice: 0n,
        gasToken: zeroAddress, refundReceiver: zeroAddress, nonce } },
  } as const;
}

const task = parseMandate({ task: 'Invoice', allow: [{ pay: { to: TREASURY, token: 'USDC', max: '50' } }],
  uses: 1, expiresIn: 600 }, { policy, agentId: 'demo-agent', issuedBy: 'admin', signed: false, now: 1, newId: () => 'm-demo' });
const plan = propose(task, 40_000_000n, 7n, 10);
assert.throws(() => propose(task, 50_000_001n, 7n, 10));
assert.throws(() => propose(task, 1n, 7n, task.expiresAt));
assert.throws(() => propose({ ...task, maxUsd: 1n }, 1n, 7n, 10));
assert.throws(() => propose({ ...task, actions: [...task.actions, ...task.actions] }, 1n, 7n, 10));
const tx = plan.proposal;
const digest = hashTypedData(tx);
for (const change of [{ nonce: 8n }, { operation: 1 }, { gasPrice: 1n }, { value: 1n },
  { data: propose(task, 41_000_000n, 7n, 10).proposal.message.data }]) {
  assert.notEqual(hashTypedData({ ...tx, message: { ...tx.message, ...change } }), digest);
}
assert.notEqual(hashTypedData({ ...tx, domain: { ...tx.domain, chainId: 2 } }), digest);
const owner = privateKeyToAccount(generatePrivateKey());
const signature = await owner.signTypedData(tx);
assert.ok(await verifyTypedData({ ...tx, address: owner.address, signature }));
assert.equal(await verifyTypedData({ ...tx, message: { ...tx.message, nonce: 8n }, address: owner.address, signature }), false);
console.log({ ...plan, proposal: digest });
