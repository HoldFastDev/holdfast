/**
 * Sets up the challenge in an empty folder (run from the repository after `npm run build`):
 *
 *   node challenge/setup.mjs --pay <address> [--dir challenge-run]
 *
 * <address> is the one address the agent may pay (yours, on Base Sepolia). Writes, in --dir:
 *   keys/challenge.json    the agent's new key, encrypted
 *   config/policies.json   its rules: USDC on Base Sepolia, up to $1 a payment and $5 a day to <address>
 *   .env                   settings, the dashboard token's hash, the key password and the agent token
 * and prints the agent's address (to fund from faucets) and the dashboard token, once.
 *
 * Base Sepolia is a test network: its USDC and ETH are free from faucets and worth nothing.
 */
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { getAddress, isAddress } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { parsePolicyConfig } from '../dist/engine/config.js';
import { encryptKeystore } from '../dist/signer/keystore.js';

// Circle's USDC on Base Sepolia (developers.circle.com, checked 2026-12-14).
const USDC = '0x036CbD53842c5426634e7929541eC2318f3dCF7e';
const CHAIN_ID = 84532;
const RPC = 'https://sepolia.base.org';

const args = process.argv.slice(2);
const flag = (name) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
};
const pay = flag('pay');
const dir = resolve(flag('dir') ?? 'challenge-run');
if (!pay || !isAddress(pay, { strict: false })) {
  console.error('Usage: node challenge/setup.mjs --pay <your address> [--dir challenge-run]');
  process.exit(2);
}
for (const rel of ['.env', 'config/policies.json', 'keys/challenge.json']) {
  if (existsSync(join(dir, rel))) {
    console.error(`${join(dir, rel)} already exists. Use an empty folder.`);
    process.exit(1);
  }
}

const sha = (s) => createHash('sha256').update(s, 'utf8').digest('hex');
const key = generatePrivateKey();
const address = privateKeyToAccount(key).address;
const password = randomBytes(24).toString('base64url');
const adminToken = randomBytes(32).toString('base64url');
const agentToken = randomBytes(32).toString('base64url');

const policy = {
  agents: {
    challenge: {
      chainId: CHAIN_ID,
      agentAddress: address,
      signer: { type: 'keystore', path: 'keys/challenge.json' },
      authTokenSha256: sha(agentToken),
      allowedContracts: [USDC],
      allowedRecipients: [getAddress(pay)],
      whitelistedSpenders: [],
      nativeUsdPrice: '3000',
      tokens: { [USDC]: { standard: 'erc20', symbol: 'USDC', decimals: 6, priceUsd: '1' } },
      softLimitUsd: 1,
      dailyLimitUsd: 5,
      maxSingleApprovalUsd: 1,
      // Each allowed payment may burn at most 5 cents of gas, so fees can't be inflated to drain it.
      maxTxFeeUsd: 0.05,
      maxSignatureLifetimeSec: 3600,
    },
  },
};
parsePolicyConfig(policy);

const env = [
  '# Holdfast challenge. Keep this file private: it unlocks the agent key.',
  `UPSTREAM_RPC_URL=${RPC}`,
  'HOST=127.0.0.1',
  'PORT=8787',
  'POLICY_CONFIG_PATH=config/policies.json',
  'DATABASE_PATH=data/holdfast.db',
  'LOG_LEVEL=warn',
  '# Every visitor shares one agent; the challenge server limits each of them instead.',
  'INTERCEPT_RATE_LIMIT_PER_MINUTE=600',
  `ADMIN_TOKEN_SHA256=${sha(adminToken)}`,
  `SIGNER_KEYSTORE_PASSWORD=${password}`,
  `CHALLENGE_AGENT_TOKEN=${agentToken}`,
  'CHALLENGE_EXPLORER=https://sepolia.basescan.org',
  '',
].join('\n');

mkdirSync(join(dir, 'keys'), { recursive: true });
mkdirSync(join(dir, 'config'), { recursive: true });
mkdirSync(join(dir, 'data'), { recursive: true });
writeFileSync(join(dir, 'keys/challenge.json'), `${JSON.stringify(encryptKeystore(key, address, password), null, 2)}\n`, { flag: 'wx', mode: 0o600 });
writeFileSync(join(dir, 'config/policies.json'), `${JSON.stringify(policy, null, 2)}\n`, { flag: 'wx', mode: 0o644 });
writeFileSync(join(dir, '.env'), env, { flag: 'wx', mode: 0o600 });

console.log(`
Challenge set up in ${dir}

  Agent             ${address} on Base Sepolia
  May pay           ${getAddress(pay)}: up to $1 a payment, $5 a day

  Dashboard token   ${adminToken}   (shown once; for the owner dashboard)

Next:
  1. Fund the agent from faucets (free): test USDC from faucet.circle.com (Base Sepolia),
     and a little Base Sepolia ETH for gas.
  2. Start it from that folder:  node <path to repo>/challenge/server.mjs
`);
