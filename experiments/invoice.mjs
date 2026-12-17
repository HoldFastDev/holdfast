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
const content = readFileSync(new URL('./InvoiceAccount.sol', import.meta.url), 'utf8');
const output = JSON.parse(solc.compile(JSON.stringify({ language: 'Solidity', sources: { 'test.sol': { content } },
  settings: { evmVersion: 'shanghai', outputSelection: { '*': { '*': ['abi','evm.bytecode.object'] } } } })));
assert.deepEqual(output.errors?.filter(e => e.severity === 'error') ?? [], []);
const { InvoiceAccount, TestCredit } = output.contracts['test.sol'];
const socket = createServer().listen(0, '127.0.0.1');
await once(socket, 'listening');
const { port } = socket.address();
socket.close();
await once(socket, 'close');
const server = spawn('anvil', ['--host','127.0.0.1','--port',String(port),'--accounts','0','--chain-id','31337'],
  { stdio: 'ignore', windowsHide: true });
try {
  const fresh = () => privateKeyToAccount(generatePrivateKey());
  const [operator, payee, other] = [fresh(),fresh(),fresh()];
  const client = createTestClient({ mode: 'anvil', chain: foundry,
    transport: http('http://127.0.0.1:' + port, { retryCount: 0, timeout: 2000 }) })
    .extend(publicActions).extend(walletActions);
  for (let i=0; i<80 && !await client.getChainId().catch(() => 0); i++) await wait(100);
  assert.equal(server.exitCode, null);
  assert.equal(await client.getChainId(), 31337);
  assert.match(await client.request({ method: 'web3_clientVersion' }), /anvil/i);
  for (const account of [operator,other]) await client.setBalance({ address: account.address, value: 10n ** 19n });
  const receipt = hash => client.waitForTransactionReceipt({ hash, timeout: 10000, pollingInterval: 50 });
  const created = await receipt(await client.deployContract({ account: operator, abi: InvoiceAccount.abi,
    bytecode: '0x'+InvoiceAccount.evm.bytecode.object, args: [operator.address,payee.address,50n] }));
  assert.equal(created.status, 'success');
  const target = { address: created.contractAddress, abi: InvoiceAccount.abi };
  const token = await client.readContract({ ...target, functionName: 'asset' });
  const balance = address => client.readContract({ address: token, abi: TestCredit.abi, functionName: 'balanceOf', args: [address] });
  // Every request goes directly to Anvil. No Holdfast process or policy participates.
  for (const [name,account,to,amount,expected] of [
    ['wrong recipient',operator,other,40n,'reverted'],
    ['over cap',operator,payee,51n,'reverted'],
    ['wrong operator',other,payee,40n,'reverted'],
    ['authorized',operator,payee,40n,'success'],
    ['second payment',operator,payee,1n,'reverted'],
  ]) {
    const before = await balance(payee.address);
    const r = await receipt(await client.writeContract({ ...target, account, functionName: 'pay',
      args: [to.address, amount], gas: 150000n }));
    const after = await balance(payee.address);
    console.log(name, r.status, 'payee units', String(after));
    assert.equal(r.status, expected);
    assert.equal(after, before + (expected === 'success' ? amount : 0n));
    assert.equal(await balance(other.address), 0n);
    assert.equal(await balance(target.address), 100n-after);
  }
} finally { server.kill(); }
