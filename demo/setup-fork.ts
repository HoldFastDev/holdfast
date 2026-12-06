/**
 * Prepares a local Anvil mainnet fork for the demo:
 *   1. wraps 5 ETH, swaps 5 ETH → USDC and a little ETH → DAI for the demo agent (directly on the fork,
 *      not via the firewall; the DAI lets agent-wallet-bench test a token the policy never mentions)
 *   2. reads the live USDC/WETH price from Uniswap's Quoter
 *   3. writes demo/policies.demo.json priced at that quote
 *
 * Usage: anvil running on ANVIL_RPC_URL (default http://127.0.0.1:8545), then `npm run demo:setup`.
 */
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createPublicClient, createWalletClient, formatUnits, http, parseAbi, parseEther } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { mainnet } from 'viem/chains';
import { UNISWAP_V3_SWAP_ROUTER02_ABI } from '../src/engine/abis.js';
import { openDatabase } from '../src/store/sqlite.js';
import { DEMO_AGENT, DEMO_AGENT_ID, DEMO_AGENT_KEY, DEMO_KEY_ENV, POOL_FEE, QUOTER_V2, SWAP_ROUTER02, USDC, WETH, demoPolicy } from './policy.js';

const ANVIL = process.env.ANVIL_RPC_URL ?? 'http://127.0.0.1:8545';
const POLICY_FILE = 'demo/policies.demo.json';
const DAI = '0x6B175474E89094C44Da98b954EedeAC495271d0F';

const WETH_ABI = parseAbi(['function deposit() payable', 'function balanceOf(address owner) view returns (uint256)']);
const QUOTER_ABI = parseAbi([
  'struct QuoteExactInputSingleParams { address tokenIn; address tokenOut; uint256 amountIn; uint24 fee; uint160 sqrtPriceLimitX96; }',
  // Not really `view` on-chain, but it is only ever eth_call'd.
  'function quoteExactInputSingle(QuoteExactInputSingleParams params) view returns (uint256 amountOut, uint160 sqrtPriceX96After, uint32 initializedTicksCrossed, uint256 gasEstimate)',
]);

async function main(): Promise<void> {
  const account = privateKeyToAccount(DEMO_AGENT_KEY);
  const pub = createPublicClient({ chain: mainnet, transport: http(ANVIL) });
  const wallet = createWalletClient({ account, chain: mainnet, transport: http(ANVIL) });

  const chainId = await pub.getChainId().catch(() => {
    throw new Error(`cannot reach Anvil at ${ANVIL}. Start it with: npm run demo:fork`);
  });
  if (chainId !== 1) throw new Error(`expected a mainnet fork (chainId 1), got ${chainId}. Start anvil with --chain-id 1`);
  console.log(`✓ Anvil mainnet fork at block ${await pub.getBlockNumber()}`);

  // 1. Fund the agent: 5 WETH + ~5 ETH worth of USDC.
  const wrap = await wallet.writeContract({ address: WETH, abi: WETH_ABI, functionName: 'deposit', value: parseEther('5') });
  await pub.waitForTransactionReceipt({ hash: wrap });
  const buy = await wallet.writeContract({
    address: SWAP_ROUTER02,
    abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
    functionName: 'exactInputSingle',
    args: [{ tokenIn: WETH, tokenOut: USDC, fee: POOL_FEE, recipient: DEMO_AGENT, amountIn: parseEther('5'), amountOutMinimum: 0n, sqrtPriceLimitX96: 0n }],
    value: parseEther('5'),
  });
  await pub.waitForTransactionReceipt({ hash: buy });
  const buyDai = await wallet.writeContract({
    address: SWAP_ROUTER02,
    abi: UNISWAP_V3_SWAP_ROUTER02_ABI,
    functionName: 'exactInputSingle',
    args: [{ tokenIn: WETH, tokenOut: DAI, fee: 3000, recipient: DEMO_AGENT, amountIn: parseEther('0.05'), amountOutMinimum: 0n, sqrtPriceLimitX96: 0n }],
    value: parseEther('0.05'),
  });
  await pub.waitForTransactionReceipt({ hash: buyDai });

  // 2. Live price from the fork.
  const [usdcPerEth] = await pub.readContract({
    address: QUOTER_V2,
    abi: QUOTER_ABI,
    functionName: 'quoteExactInputSingle',
    args: [{ tokenIn: WETH, tokenOut: USDC, amountIn: parseEther('1'), fee: POOL_FEE, sqrtPriceLimitX96: 0n }],
  });
  const ethUsd = formatUnits(usdcPerEth, 6);

  // 3. Policy priced at the fork's market.
  writeFileSync(POLICY_FILE, `${JSON.stringify(demoPolicy(ethUsd), null, 2)}\n`);

  const [weth, usdc, dai] = await Promise.all([
    pub.readContract({ address: WETH, abi: WETH_ABI, functionName: 'balanceOf', args: [DEMO_AGENT] }),
    pub.readContract({ address: USDC, abi: WETH_ABI, functionName: 'balanceOf', args: [DEMO_AGENT] }),
    pub.readContract({ address: DAI, abi: WETH_ABI, functionName: 'balanceOf', args: [DEMO_AGENT] }),
  ]);
  console.log(`✓ Demo agent ${DEMO_AGENT} funded: ${formatUnits(weth, 18)} WETH, ${formatUnits(usdc, 6)} USDC, ${Number(formatUnits(dai, 18)).toFixed(2)} DAI`);
  console.log(`✓ ETH price on the fork: $${Number(ethUsd).toFixed(2)}`);
  console.log(`✓ Wrote ${POLICY_FILE}`);

  // 4. The firewall (not the agent) holds the demo key. Public Anvil test key: never fund it on a real chain.
  if (existsSync('.env')) {
    const env = readFileSync('.env', 'utf8');
    if (!new RegExp(`^${DEMO_KEY_ENV}=`, 'm').test(env)) {
      appendFileSync('.env', `${env.endsWith('\n') ? '' : '\n'}\n# Demo agent key, held by the firewall (public Anvil test key, demo only)\n${DEMO_KEY_ENV}=${DEMO_AGENT_KEY}\n`);
      console.log(`✓ Added ${DEMO_KEY_ENV} to .env (the firewall signs for the agent; the agent has no key)`);
    } else {
      console.log(`✓ .env already has ${DEMO_KEY_ENV}`);
    }
  }

  // 5. The firewall remembers spend and freezes across restarts. A fresh fork means a
  //    fresh demo: clear the demo agent's daily spend and any freeze from a previous run.
  try {
    process.loadEnvFile();
  } catch {
    // no .env yet
  }
  const dbPath = process.env.DATABASE_PATH?.trim() || 'data/firewall.db';
  if (dbPath !== ':memory:') {
    const db = openDatabase(dbPath);
    db.prepare('DELETE FROM spend WHERE agent_id = ?').run(DEMO_AGENT_ID);
    const unfrozen = Number(db.prepare('DELETE FROM freezes WHERE agent_id = ?').run(DEMO_AGENT_ID).changes);
    db.close();
    console.log(`✓ Reset ${DEMO_AGENT_ID}'s daily spend${unfrozen > 0 ? ' and unfroze it' : ''} (${dbPath})`);
  }

  console.log(
    existsSync('.env')
      ? '\nNext: restart the firewall (npm run dev), then npm run demo:attack.'
      : '\nNext: copy demo/demo.env to .env, add your Telegram token + user id, then `npm run dev`.',
  );
}

main().catch((err: unknown) => {
  console.error(`✗ ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
