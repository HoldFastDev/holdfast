// The agent's key is stolen. It still cannot take more than the on-chain cap Holdfast planned.
// Local chain only: Safe 1.4.1, Safe's Allowance Module and a test token. Nothing here touches a network.
// Run from the repository root after `npm run build`: node experiments/vault/demo.mjs
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  createPublicClient, createWalletClient, custom, encodeFunctionData, encodePacked,
  parseEventLogs, size, zeroAddress, concat, pad,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { parsePolicyConfig } from '../../dist/engine/config.js';
import { ALLOWANCE_ABI, ALLOWANCE_MODULE, parseCap, planVault } from '../../dist/vault/plan.js';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, 'package.json'));
const ganache = require('ganache');
const solc = require('solc');
const CHAIN = 8453;

// Compile the module from Safe's published source and a minimal token.
const sources = Object.fromEntries(['AllowanceModule.sol', 'Enum.sol', 'SignatureDecoder.sol', 'TestToken.sol']
  .map(name => [name, { content: readFileSync(join(here, 'contracts', name), 'utf8') }]));
const compiled = JSON.parse(solc.compile(JSON.stringify({
  language: 'Solidity', sources,
  settings: { optimizer: { enabled: true, runs: 200 }, outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } } },
})));
const errors = (compiled.errors ?? []).filter(e => e.severity === 'error');
if (errors.length) throw new Error(errors.map(e => e.formattedMessage).join('\n'));
const artifact = (file, name) => ({ abi: compiled.contracts[file][name].abi, bytecode: '0x' + compiled.contracts[file][name].evm.bytecode.object });
const safeArtifact = path => {
  const a = require(`@safe-global/safe-contracts/build/artifacts/contracts/${path}.json`);
  return { abi: a.abi, bytecode: a.bytecode };
};

const keys = { owner: generatePrivateKey(), agent: generatePrivateKey(), attacker: generatePrivateKey() };
const owner = privateKeyToAccount(keys.owner);
const agent = privateKeyToAccount(keys.agent);
const attacker = privateKeyToAccount(keys.attacker);
const provider = ganache.provider({
  logging: { quiet: true },
  chain: { chainId: CHAIN, hardfork: 'merge' },
  wallet: { accounts: Object.values(keys).map(secretKey => ({ secretKey, balance: '0x' + (10n ** 20n).toString(16) })) },
});
const transport = custom(provider);
const chain = { id: CHAIN, name: 'local', nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [] } } };
const pub = createPublicClient({ chain, transport });
const walletFor = account => createWalletClient({ account, chain, transport });

async function deploy(contract, args = []) {
  const hash = await walletFor(owner).deployContract({ abi: contract.abi, bytecode: contract.bytecode, args });
  const receipt = await pub.waitForTransactionReceipt({ hash });
  if (receipt.status !== 'success') throw new Error('deployment failed');
  return receipt.contractAddress;
}
async function send(account, to, abi, functionName, args) {
  const hash = await walletFor(account).writeContract({ address: to, abi, functionName, args, gas: 3_000_000n });
  return pub.waitForTransactionReceipt({ hash });
}

// Safe 1.4.1, one owner.
const safeSingleton = await deploy(safeArtifact('Safe.sol/Safe'));
const factory = safeArtifact('proxies/SafeProxyFactory.sol/SafeProxyFactory');
const factoryAddress = await deploy(factory);
const multiSend = safeArtifact('libraries/MultiSendCallOnly.sol/MultiSendCallOnly');
const multiSendAddress = await deploy(multiSend);
const SAFE = safeArtifact('Safe.sol/Safe').abi;
const setup = encodeFunctionData({ abi: SAFE, functionName: 'setup',
  args: [[owner.address], 1n, zeroAddress, '0x', zeroAddress, zeroAddress, 0n, zeroAddress] });
const created = await send(owner, factoryAddress, factory.abi, 'createProxyWithNonce', [safeSingleton, setup, 1n]);
const safe = parseEventLogs({ abi: factory.abi, logs: created.logs, eventName: 'ProxyCreation' })[0].args.proxy;

// The module at its published Base address, and $1,000,000 of test USDC in the Safe.
const module = artifact('AllowanceModule.sol', 'AllowanceModule');
const scratch = await deploy(module);
await provider.request({ method: 'evm_setAccountCode', params: [ALLOWANCE_MODULE[CHAIN], await pub.getCode({ address: scratch })] });
const token = artifact('TestToken.sol', 'TestToken');
const usdc = await deploy(token, [safe, 1_000_000n * 10n ** 6n]);
const balance = address => pub.readContract({ address: usdc, abi: token.abi, functionName: 'balanceOf', args: [address] });

// Holdfast plans the caps from the agent's policy. The Safe owner signs the batch.
const policy = parsePolicyConfig({ agents: { treasury: {
  chainId: CHAIN, agentAddress: agent.address, nativeUsdPrice: '3000', softLimitUsd: 500, dailyLimitUsd: 500,
  allowedContracts: [usdc], allowedRecipients: [owner.address], whitelistedSpenders: [], maxSingleApprovalUsd: 500,
  tokens: { [usdc]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' } },
} } }).get('treasury');
const plan = planVault(policy, safe, [parseCap('USDC=500', policy)]);
const batch = concat(plan.transactions.map(t => encodePacked(['uint8', 'address', 'uint256', 'uint256', 'bytes'],
  [0, t.to, 0n, BigInt(size(t.data)), t.data])));
const ownerSignature = concat([pad(owner.address), pad('0x0'), '0x01']); // msg.sender is the only owner
const multiSendData = encodeFunctionData({ abi: multiSend.abi, functionName: 'multiSend', args: [batch] });
const applied = await send(owner, safe, SAFE, 'execTransaction',
  [multiSendAddress, 0n, multiSendData, 1, 0n, 0n, 0n, zeroAddress, zeroAddress, ownerSignature]);
if (parseEventLogs({ abi: SAFE, logs: applied.logs, eventName: 'ExecutionSuccess' }).length !== 1) throw new Error('Safe batch failed');

// The attacker holds the agent's key and calls the module directly. No Holdfast process is running.
// The module is compiled from Safe's current source, not the deployed 0.1.x bytecode, which also accepts ECDSA
// delegate signatures. Check the deployed contract on your chain before relying on this result.
async function steal(amount) {
  // With an empty signature the module authenticates the caller as the delegate. Both published versions accept this.
  const receipt = await send(agent, plan.module, ALLOWANCE_ABI, 'executeAllowanceTransfer',
    [safe, usdc, attacker.address, amount, zeroAddress, 0n, agent.address, '0x']).catch(() => ({ status: 'reverted' }));
  return receipt.status;
}
const dollars = units => '$' + (Number(units) / 1e6).toLocaleString('en-US');
const rows = [];
async function attempt(label, units) {
  const status = await steal(units);
  rows.push([label, dollars(units), status === 'success' ? 'paid' : 'refused by the chain', dollars(await balance(attacker.address))]);
}
await attempt('Drain everything', 1_000_000n * 10n ** 6n);
await attempt('Take $500', 500n * 10n ** 6n);
await attempt('Take $1 more', 10n ** 6n);
await provider.request({ method: 'evm_increaseTime', params: [24 * 3600] });
await provider.request({ method: 'evm_mine', params: [] });
await attempt('Next day, drain everything', 1_000_000n * 10n ** 6n);
await attempt('Next day, take $500', 500n * 10n ** 6n);

console.log(`Safe holds $1,000,000. Holdfast capped the agent key at ${dollars(plan.caps[0].amount)} per day on-chain.`);
console.log('The attacker has the agent key itself and bypasses Holdfast entirely.\n');
console.log(['Attempt', 'Amount', 'Result', 'Attacker total'].map((h, i) => i ? h.padStart(i === 2 ? 22 : 16) : h.padEnd(28)).join(''));
for (const r of rows) console.log(r.map((c, i) => i ? String(c).padStart(i === 2 ? 22 : 16) : c.padEnd(28)).join(''));
console.log(`\nSafe balance after two days: ${dollars(await balance(safe))}`);
if (await balance(attacker.address) !== 1000n * 10n ** 6n) throw new Error('Cap did not hold');
