import { parsePolicyConfig } from '../dist/engine/config.js';
import { parseMandate } from '../dist/engine/mandates.js';
import { tryPolicy } from '../dist/cli/try.js';
import { compilePayment } from './compilePayment.mjs';
import { concatHex, padHex, toHex, parseEventLogs, encodeFunctionData, zeroAddress } from 'viem';
// Requires Anvil on PATH and an isolated npm prefix containing solc@0.8.30.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { createServer } from 'node:net';
import { setTimeout as wait } from 'node:timers/promises';
import { createTestClient, http, publicActions, walletActions } from 'viem';
import { foundry } from 'viem/chains';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

const solc = createRequire(resolve(process.argv[2] ?? 'experiments', 'package.json'))('solc');
assert.match(solc.version(), /^0\.8\.30\+/);
const content =
  readFileSync(new URL('./PaymentGuard.sol', import.meta.url), 'utf8') +
  '\n' +
  readFileSync(new URL('./InvoiceAccount.sol', import.meta.url), 'utf8');
const output = JSON.parse(
  solc.compile(
    JSON.stringify({
      language: 'Solidity',
      sources: { 'test.sol': { content } },
      settings: {
        viaIR: true,
        optimizer: { enabled: true },
        evmVersion: 'shanghai',
        outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } },
      },
    }),
  ),
);
assert.deepEqual(output.errors?.filter((e) => e.severity === 'error') ?? [], []);
const { PaymentGuard, TestCredit } = output.contracts['test.sol'];
const socket = createServer().listen(0, '127.0.0.1');
await once(socket, 'listening');
const { port } = socket.address();
socket.close();
await once(socket, 'close');
const server = spawn(
  'anvil',
  ['--host', '127.0.0.1', '--port', String(port), '--accounts', '0', '--chain-id', '31337'],
  { stdio: 'ignore', windowsHide: true },
);
try {
  const fresh = () => privateKeyToAccount(generatePrivateKey());
  const [operator, payee, other] = [fresh(), fresh(), fresh()];
  const client = createTestClient({
    mode: 'anvil',
    chain: foundry,
    transport: http('http://127.0.0.1:' + port, { retryCount: 0, timeout: 2000 }),
  })
    .extend(publicActions)
    .extend(walletActions);
  for (let i = 0; i < 80 && !(await client.getChainId().catch(() => 0)); i++) await wait(100);
  assert.equal(server.exitCode, null);
  assert.equal(await client.getChainId(), 31337);
  assert.match(await client.request({ method: 'web3_clientVersion' }), /anvil/i);
  for (const account of [operator, other])
    await client.setBalance({ address: account.address, value: 10n ** 19n });
  const receipt = (hash) => client.waitForTransactionReceipt({ hash, timeout: 10000, pollingInterval: 50 });
  const require = createRequire(resolve(process.argv[2] ?? 'experiments', 'package.json'));
  const artifact = (name) =>
    require('@safe-global/safe-contracts/build/artifacts/contracts/' + name + '.json');
  const safe = artifact('Safe.sol/Safe');
  const factory = artifact('proxies/SafeProxyFactory.sol/SafeProxyFactory');
  const compile = (name) => ({ abi: name.abi, bytecode: '0x' + name.evm.bytecode.object });
  const deploy = async (contract, args = []) => {
    const result = await receipt(
      await client.deployContract({
        account: operator,
        abi: contract.abi,
        bytecode: contract.bytecode,
        args,
      }),
    );
    assert.equal(result.status, 'success');
    return result.contractAddress;
  };
  const write = async (target, fn, args, account = operator, expected = 'success') => {
    const result = await receipt(
      await client.writeContract({ ...target, account, functionName: fn, args, gas: 3000000n }),
    );
    assert.equal(result.status, expected, fn);
    return result;
  };
  const singleton = await deploy(safe);
  const maker = { address: await deploy(factory), abi: factory.abi };
  const setup = encodeFunctionData({
    abi: safe.abi,
    functionName: 'setup',
    args: [[operator.address], 1n, zeroAddress, '0x', zeroAddress, zeroAddress, 0n, zeroAddress],
  });
  const created = await write(maker, 'createProxyWithNonce', [singleton, setup, 1n]);
  const wallet = parseEventLogs({ abi: factory.abi, logs: created.logs, eventName: 'ProxyCreation' })[0].args
    .proxy;
  const target = { address: wallet, abi: safe.abi };
  const read = (functionName, args = []) => client.readContract({ ...target, functionName, args });
  assert.equal(await read('VERSION'), '1.4.1');
  const sentinel = toHex(1, { size: 20 });
  const checkModules = async () =>
    assert.deepEqual((await read('getModulesPaginated', [sentinel, 10n]))[0], []);
  await checkModules();
  const token = { address: await deploy(compile(TestCredit)), abi: TestCredit.abi };
  const asset = token.address;
  const balance = (address) => client.readContract({ ...token, functionName: 'balanceOf', args: [address] });
  const now = Number((await client.getBlock()).timestamp) * 1000;
  const agentId = 'demo-agent';
  const spec = tryPolicy(wallet);
  Object.assign(spec.agents[agentId], {
    chainId: 31337,
    allowedContracts: [asset],
    allowedRecipients: [payee.address],
    tokens: { [asset]: { standard: 'erc20', symbol: 'TEST', decimals: 0, priceUsd: '1' } },
  });
  const policy = parsePolicyConfig(spec).get(agentId);
  const task = parseMandate(
    {
      task: 'Invoice',
      allow: [{ pay: { to: payee.address, token: 'TEST', max: '50' } }],
      uses: 1,
      expiresIn: 600,
    },
    { policy, agentId, issuedBy: 'admin', signed: false, now, newId: () => 'm-local' },
  );
  const ctx = {
    asset,
    wallet,
    chainId: 31337,
    agentId,
    operator: operator.address,
    revoker: other.address,
    now,
    nonce: 1n,
  };
  for (const change of [
    { maxUsd: 1n },
    { maxUses: 2 },
    { newRestriction: true },
    { expiresAt: now },
    { actions: [] },
  ]) {
    assert.equal(compilePayment({ ...task, ...change }, ctx, 40n).digest, undefined);
  }
  for (let n = 0n; n <= 51n; n++) assert.equal(!!compilePayment(task, ctx, n).digest, n >= 1n && n <= 50n);
  const plan = compilePayment(task, ctx, 40n);
  const tx = plan.message;
  const fields = (m) => [
    m.to,
    m.value,
    m.data,
    m.operation,
    m.safeTxGas,
    m.baseGas,
    m.gasPrice,
    m.gasToken,
    m.refundReceiver,
  ];
  assert.equal(await read('getTransactionHash', [...fields(tx), tx.nonce]), plan.digest);
  const guard = { address: await deploy(compile(PaymentGuard), plan.constructorArgs), abi: PaymentGuard.abi };
  const execute = (m, expected, account = operator) => {
    const signature = concatHex([padHex(account.address, { size: 32 }), toHex(0, { size: 32 }), '0x01']);
    return write(target, 'execTransaction', [...fields(m), signature], account, expected);
  };
  const setGuard = (address) =>
    encodeFunctionData({ abi: safe.abi, functionName: 'setGuard', args: [address] });
  await execute({ ...tx, to: wallet, data: setGuard(guard.address) }, 'success');
  assert.equal(await read('nonce'), 1n);
  await write(token, 'transfer', [wallet, 100n]);
  const transfer = (to, n) => encodeFunctionData({ abi: token.abi, functionName: 'transfer', args: [to, n] });
  const results = {};
  const operatorControl = await read('getOwners');
  assert.deepEqual(operatorControl, [operator.address]);
  assert.equal(await read('getThreshold'), 1n);
  // Operator transactions deliberately omit the ordinary service. Trust only the installed restriction.
  const deny = async (label, change = {}, account = operator) => {
    const before = await read('nonce');
    await execute({ ...tx, ...change }, 'reverted', account);
    assert.equal(await read('nonce'), before);
    assert.equal(await balance(payee.address), before === 1n ? 0n : 40n);
    assert.equal(await balance(wallet), before === 1n ? 100n : 60n);
    results[label] = 'reverted';
  };
  await deny('recipient', { data: transfer(other.address, 40n) });
  await deny('withinCapButChanged', { data: transfer(payee.address, 41n) });
  await deny('overCap', { data: transfer(payee.address, 51n) });
  const alternate = { address: await deploy(compile(TestCredit)), abi: TestCredit.abi };
  await write(alternate, 'transfer', [wallet, 100n]);
  await deny('asset', { to: alternate.address });
  assert.equal(await client.readContract({ ...alternate, functionName: 'balanceOf', args: [wallet] }), 100n);
  await deny('changedGas', { safeTxGas: 100000n });
  await deny('refund', { refundReceiver: other.address });
  await deny('operator', {}, other);
  await deny('administration', { to: wallet, data: setGuard(zeroAddress) });
  await deny('moduleChange', {
    to: wallet,
    data: encodeFunctionData({ abi: safe.abi, functionName: 'enableModule', args: [other.address] }),
  });
  await checkModules();
  await write(guard, 'revoke', [], operator, 'reverted');
  const snap = await client.snapshot();
  await write(guard, 'revoke', [], other);
  await deny('revoked');
  await client.revert({ id: snap });
  const timeSnap = await client.snapshot();
  await client.setNextBlockTimestamp({ timestamp: plan.constructorArgs[4] });
  await deny('expired');
  await client.revert({ id: timeSnap });
  const accepted = await execute(tx, 'success');
  results.authorized = accepted.status;
  assert.equal(await balance(payee.address), 40n);
  await deny('replay');
  assert.equal(await balance(other.address), 0n);
  assert.equal(await read('nonce'), 2n);
  console.log(
    JSON.stringify(
      {
        coverage: plan.coverage,
        localOnly: true,
        safeVersion: await read('VERSION'),
        amountChecks: 52,
        tokenUnitsCap: Number(task.actions[0].max),
        digestParity: true,
        results,
        payeeUnits: Number(await balance(payee.address)),
      },
      null,
      2,
    ),
  );
} finally {
  server.kill();
}
