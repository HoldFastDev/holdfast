/**
 * `holdfast init`: sets Holdfast up in the current folder for one agent, in about a minute.
 *
 * It asks a few questions (or reads them from flags), then writes:
 *   keys/<agent>.json      the agent's new key, encrypted (the agent itself never sees it)
 *   config/policies.json   the agent's rules
 *   .env                   settings, the dashboard token's hash and, if generated, the key password
 *   .gitignore             so none of the above ends up in a repository
 * and prints the agent's address, the dashboard token and the agent's token once.
 *
 * Nothing is overwritten: if Holdfast is already set up here, it stops.
 */
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { getAddress, isAddress, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { CHAINS } from '../engine/chains.js';
import { parsePolicyConfig } from '../engine/config.js';
import { encryptKeystore, MIN_PASSWORD_LENGTH } from '../signer/keystore.js';
import { ask, askHidden, askUntil } from './prompt.js';

/** Public endpoints, fine for trying Holdfast; rate-limited, so use your own provider for real volume. */
export const PUBLIC_RPC: Readonly<Record<string, string>> = {
  ethereum: 'https://ethereum-rpc.publicnode.com',
  base: 'https://mainnet.base.org',
  arbitrum: 'https://arb1.arbitrum.io/rpc',
  optimism: 'https://mainnet.optimism.io',
};

const NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export interface InitAnswers {
  name: string;
  chain: string;
  rpcUrl: string;
  /** Price of the chain's native token in USD, for valuing gas and native transfers. */
  nativeUsdPrice: string;
  recipients: Address[];
  /** Above this, a payment waits for the owner. */
  askAboveUsd: number;
  dailyLimitUsd: number;
  /** Pay-per-use services (x402) the owner hasn't listed: per-payment and 24-hour limits. null: off. */
  x402: { maxPaymentUsd: string; dailyLimitUsd: string } | null;
  /** null: generate one and keep it in .env so Holdfast starts on its own. */
  password: string | null;
}

export interface InitSetup {
  address: Address;
  adminToken: string;
  agentToken: string;
  /** The generated key password, or null if the owner chose their own (not stored). */
  generatedPassword: string | null;
  /** Relative path → contents. */
  files: Record<string, string>;
}

export function checkName(v: string): string | null {
  return NAME.test(v) ? null : 'Use lowercase letters, digits, - and _ (up to 64), starting with a letter or digit.';
}
export function checkChain(v: string): string | null {
  return CHAINS[v] ? null : `Choose one of: ${Object.keys(CHAINS).join(', ')}.`;
}
export function checkUrl(v: string): string | null {
  try {
    const u = new URL(v);
    return u.protocol === 'https:' || u.protocol === 'http:' ? null : 'The RPC address must start with https://.';
  } catch {
    return 'That is not a web address.';
  }
}
/** "0.5", ".50", "$250" and "1,000" as a plain decimal string, or null if it isn't an amount. */
export function parseUsd(v: string): string | null {
  const t = v.trim().replace(/^\$/, '').replace(/,(?=\d{3}(\D|$))/g, '');
  if (!/^(\d{1,9}(\.\d{1,2})?|\.\d{1,2})$/.test(t) || !(Number(t) > 0)) return null;
  return t.startsWith('.') ? `0${t}` : t;
}
export function checkUsd(v: string): string | null {
  return parseUsd(v) === null ? 'Enter an amount in dollars, such as 250 or 0.50.' : null;
}
export function parseRecipients(v: string): Address[] | string {
  const parts = v.split(/[\s,]+/).filter(Boolean);
  const out: Address[] = [];
  for (const p of parts) {
    if (!isAddress(p, { strict: false })) return `${p} is not an address.`;
    out.push(getAddress(p));
  }
  return [...new Set(out)];
}

/** An amount already checked with checkUsd, in plain form. */
const usd$ = (v: string): string => parseUsd(v) as string;
const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');
const envValue = (v: string) => (/^[A-Za-z0-9_./:@%+=?&-]*$/.test(v) ? v : JSON.stringify(v));

/** Everything init writes, from the answers and a key. Pure apart from randomness, so it can be tested. */
export function buildSetup(a: InitAnswers, privateKey: Hex = generatePrivateKey(), options: { scryptN?: number } = {}): InitSetup {
  const preset = CHAINS[a.chain];
  if (!preset) throw new Error(checkChain(a.chain) ?? 'unknown chain');
  const address = privateKeyToAccount(privateKey).address;
  const adminToken = randomBytes(32).toString('base64url');
  const agentToken = randomBytes(32).toString('base64url');
  const generatedPassword = a.password === null ? randomBytes(24).toString('base64url') : null;
  const password = a.password ?? (generatedPassword as string);
  const keyPath = `keys/${a.name}.json`;

  const policy = {
    agents: {
      [a.name]: {
        chain: a.chain,
        agentAddress: address,
        signer: { type: 'keystore', path: keyPath },
        authTokenSha256: sha256(agentToken),
        allowedContracts: ['USDC'],
        allowedRecipients: a.recipients,
        whitelistedSpenders: [],
        nativeUsdPrice: a.nativeUsdPrice,
        tokens: { USDC: { priceUsd: '1' } },
        softLimitUsd: a.askAboveUsd,
        dailyLimitUsd: a.dailyLimitUsd,
        maxSingleApprovalUsd: a.askAboveUsd,
        maxTxFeeUsd: a.chain === 'ethereum' ? 50 : 5,
        // Permits and payment signatures must expire within an hour.
        maxSignatureLifetimeSec: 3600,
        ...(a.x402 ? { x402: a.x402 } : {}),
      },
    },
  };
  // Refuse to write rules Holdfast itself would refuse to start with.
  parsePolicyConfig(policy);

  const env = [
    `# Written by holdfast init. Keep this file private${generatedPassword ? ': it unlocks the agent key' : ''}.`,
    `# Every setting: https://github.com/HoldFastDev/holdfast/blob/main/.env.example`,
    '',
    `UPSTREAM_RPC_URL=${envValue(a.rpcUrl)}`,
    'HOST=127.0.0.1',
    'PORT=8787',
    'POLICY_CONFIG_PATH=config/policies.json',
    'DATABASE_PATH=data/holdfast.db',
    'LOG_LEVEL=info',
    '',
    '# Dashboard admin token (only its SHA-256; the token was shown once by holdfast init)',
    `ADMIN_TOKEN_SHA256=${sha256(adminToken)}`,
    ...(generatedPassword
      ? ['', '# Password of keys/*.json. For production, move it to your secret manager.', `SIGNER_KEYSTORE_PASSWORD=${generatedPassword}`]
      : []),
    '',
  ].join('\n');

  const keystore = encryptKeystore(privateKey, address, password, options);
  return {
    address,
    adminToken,
    agentToken,
    generatedPassword,
    files: {
      [keyPath]: `${JSON.stringify(keystore, null, 2)}\n`,
      'config/policies.json': `${JSON.stringify(policy, null, 2)}\n`,
      '.env': env,
    },
  };
}

/** Lines to add to .gitignore so secrets and state stay out of a repository. */
export function gitignoreAdditions(existing: string): string {
  const have = new Set(existing.split(/\r?\n/).map((l) => l.trim()));
  const want = ['.env', 'keys/', 'data/'].filter((l) => !have.has(l) && !have.has(`/${l}`));
  if (want.length === 0) return '';
  const lead = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
  return `${lead}${existing.length > 0 ? '\n' : ''}# Holdfast: secrets and state\n${want.join('\n')}\n`;
}

/** Writes the files; never replaces one that exists. */
export function writeSetup(setup: InitSetup, dir = '.'): void {
  for (const rel of Object.keys(setup.files)) {
    if (existsSync(`${dir}/${rel}`)) throw new Error(`${rel} already exists. Holdfast looks set up here; run init in an empty folder.`);
  }
  for (const [rel, body] of Object.entries(setup.files)) {
    const path = `${dir}/${rel}`;
    mkdirSync(dirname(path), { recursive: true });
    const secret = rel === '.env' || rel.startsWith('keys/');
    writeFileSync(path, body, { flag: 'wx', mode: secret ? 0o600 : 0o644 });
  }
  mkdirSync(`${dir}/data`, { recursive: true });
  const gi = `${dir}/.gitignore`;
  const existing = existsSync(gi) ? readFileSync(gi, 'utf8') : '';
  const add = gitignoreAdditions(existing);
  if (add) writeFileSync(gi, existing + add);
}

/** Asks the RPC which chain it serves. Returns an error message, or null if it is the right one. */
export async function checkRpc(url: string, chainId: number, fetchImpl: typeof fetch = fetch): Promise<string | null> {
  try {
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      signal: AbortSignal.timeout(10_000),
    });
    const body = (await res.json()) as { result?: string };
    const got = typeof body.result === 'string' ? Number.parseInt(body.result, 16) : Number.NaN;
    if (!Number.isFinite(got)) return 'The RPC answered, but not with a chain id.';
    return got === chainId ? null : `That RPC serves chain ${got}, not ${chainId}.`;
  } catch {
    return 'Could not reach that RPC.';
  }
}

interface Flags {
  [k: string]: string | string[] | boolean | undefined;
}
export function parseFlags(args: string[]): Flags {
  const out: Flags = {};
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (!arg.startsWith('--')) throw new Error(`Unexpected argument "${arg}".`);
    const [key, inline] = arg.slice(2).split('=', 2) as [string, string | undefined];
    if (key === 'yes' || key === 'help') {
      out[key] = true;
      continue;
    }
    const value = inline ?? args[++i];
    if (value === undefined) throw new Error(`--${key} needs a value.`);
    if (key === 'pay') out.pay = [...((out.pay as string[] | undefined) ?? []), value];
    else out[key] = value;
  }
  return out;
}

const HELP = `holdfast init: set Holdfast up in this folder for one agent.

Run it with no options to be asked each question. To script it, pass them all:

  --name <agent>          the agent's name                       (default: my-agent)
  --chain <chain>         ethereum, base, arbitrum or optimism   (default: base)
  --rpc <url>             your RPC address                       (default: the chain's public one)
  --eth-price <usd>       today's ETH price, for valuing gas      (required)
  --pay <address>         an address the agent may pay; repeat for more
  --ask-above <usd>       payments above this wait for you       (default: 100)
  --daily-limit <usd>     most it may send in 24 hours            (default: 1000)
  --x402-max <usd>        let it pay x402 services you haven't listed, up to this a payment
  --x402-daily <usd>      and this in 24 hours                    (default: 10, or the daily limit)

The key password is generated and kept in .env, unless SIGNER_KEYSTORE_PASSWORD is already set.
`;

async function interactive(): Promise<InitAnswers> {
  const out = process.stdout;
  out.write('\nHoldfast setup. Press Enter to accept the answer in brackets.\n\n');
  const name = await askUntil('Agent name', 'my-agent', checkName);
  const chain = await askUntil(`Chain (${Object.keys(CHAINS).join(', ')})`, 'base', checkChain);
  const preset = CHAINS[chain] as (typeof CHAINS)[string];
  out.write(`\n  Holdfast reads ${preset.name} through an RPC. The public one works for a start; for real\n  volume, use your own from Alchemy, Infura, QuickNode or your node.\n`);
  let rpcUrl: string;
  for (;;) {
    rpcUrl = await askUntil('RPC address', PUBLIC_RPC[chain], checkUrl);
    out.write('  Checking it… ');
    const problem = await checkRpc(rpcUrl, preset.chainId);
    out.write(problem === null ? `${preset.name}, chain ${preset.chainId}.\n` : `${problem}\n`);
    if (problem === null) break;
  }
  const nativeUsdPrice = usd$(await askUntil(`\nToday's ${preset.nativeSymbol} price in USD (used to value gas; you can update it later)`, undefined, checkUsd));
  let recipients: Address[] = [];
  out.write('\n  The agent can pay only the addresses you list here, in USDC or ETH. You can add more later\n  in the dashboard. Leave it empty to decide later.\n');
  for (;;) {
    const r = parseRecipients(await ask('Addresses the agent may pay (separate with commas)', ''));
    if (typeof r !== 'string') {
      recipients = r;
      break;
    }
    out.write(`  ${r}\n`);
  }
  const askAboveUsd = Number(usd$(await askUntil('\nAsk me before any payment over $', '100', checkUsd)));
  const dailyLimitUsd = Number(
    await askUntil('Never send more than this in 24 hours, $', String(Math.max(1000, askAboveUsd)), (v) =>
      checkUsd(v) ?? (Number(usd$(v)) < askAboveUsd ? `Make it at least $${askAboveUsd}.` : null),
    ),
  );
  out.write('\n  x402 lets the agent pay for APIs and data per request, to services you have not listed.\n');
  let x402: InitAnswers['x402'] = null;
  const perPaymentRaw = await askUntil('Allow x402 payments? Most per payment in $, or Enter to skip', '', (v) => (v === '' ? null : checkUsd(v)));
  if (perPaymentRaw !== '') {
    const perPayment = usd$(perPaymentRaw);
    const daily = usd$(
      await askUntil('Most for x402 in 24 hours, $', String(Math.min(dailyLimitUsd, Math.max(10, Number(perPayment)))), (v) =>
        checkUsd(v) ?? (Number(usd$(v)) < Number(perPayment) ? `Make it at least $${perPayment}.` : Number(usd$(v)) > dailyLimitUsd ? `Make it at most $${dailyLimitUsd}, the daily limit.` : null),
      ),
    );
    x402 = { maxPaymentUsd: perPayment, dailyLimitUsd: daily };
  }
  out.write(`\n  The agent's key is stored encrypted. Press Enter to have a strong password generated and\n  kept in .env, so Holdfast starts on its own. Or type your own (at least ${MIN_PASSWORD_LENGTH} characters);\n  it is not stored, and Holdfast asks for it when it starts.\n`);
  let password: string | null = null;
  for (;;) {
    const first = await askHidden('Key password: ');
    if (first === '') break;
    if (first.length < MIN_PASSWORD_LENGTH) {
      out.write(`  At least ${MIN_PASSWORD_LENGTH} characters, please.\n`);
      continue;
    }
    if ((await askHidden('Repeat it: ')) !== first) {
      out.write('  Those did not match.\n');
      continue;
    }
    password = first;
    break;
  }
  return { name, chain, rpcUrl, nativeUsdPrice, recipients, askAboveUsd, dailyLimitUsd, x402, password };
}

async function fromFlags(f: Flags): Promise<InitAnswers> {
  const s = (k: string) => (typeof f[k] === 'string' ? (f[k] as string) : undefined);
  const need = (problem: string | null, flag: string) => {
    if (problem) throw new Error(`--${flag}: ${problem}`);
  };
  const name = s('name') ?? 'my-agent';
  need(checkName(name), 'name');
  const chain = s('chain') ?? 'base';
  need(checkChain(chain), 'chain');
  const preset = CHAINS[chain] as (typeof CHAINS)[string];
  const rpcUrl = s('rpc') ?? (PUBLIC_RPC[chain] as string);
  need(checkUrl(rpcUrl), 'rpc');
  need(await checkRpc(rpcUrl, preset.chainId), 'rpc');
  const ethPrice = s('eth-price');
  if (ethPrice === undefined) throw new Error('--eth-price is required (today\'s ETH price in USD).');
  need(checkUsd(ethPrice), 'eth-price');
  const nativeUsdPrice = usd$(ethPrice);
  const recipients = parseRecipients(((f.pay as string[] | undefined) ?? []).join(','));
  if (typeof recipients === 'string') throw new Error(`--pay: ${recipients}`);
  need(checkUsd(s('ask-above') ?? '100'), 'ask-above');
  const askAbove = usd$(s('ask-above') ?? '100');
  need(checkUsd(s('daily-limit') ?? '1000'), 'daily-limit');
  const daily = usd$(s('daily-limit') ?? String(Math.max(1000, Number(askAbove))));
  if (Number(daily) < Number(askAbove)) throw new Error('--daily-limit must be at least --ask-above.');
  let x402: InitAnswers['x402'] = null;
  const x402Max = s('x402-max');
  if (x402Max !== undefined) {
    need(checkUsd(x402Max), 'x402-max');
    const perPayment = usd$(x402Max);
    need(checkUsd(s('x402-daily') ?? '10'), 'x402-daily');
    const x402Daily = usd$(s('x402-daily') ?? String(Math.min(Number(daily), Math.max(10, Number(perPayment)))));
    if (Number(x402Daily) < Number(perPayment)) throw new Error('--x402-daily must be at least --x402-max.');
    if (Number(x402Daily) > Number(daily)) throw new Error('--x402-daily must not exceed --daily-limit.');
    x402 = { maxPaymentUsd: perPayment, dailyLimitUsd: x402Daily };
  } else if (s('x402-daily') !== undefined) throw new Error('--x402-daily needs --x402-max.');
  const password = process.env.SIGNER_KEYSTORE_PASSWORD?.trim() || null;
  if (password !== null && password.length < MIN_PASSWORD_LENGTH) throw new Error(`SIGNER_KEYSTORE_PASSWORD must be at least ${MIN_PASSWORD_LENGTH} characters.`);
  return { name, chain, rpcUrl, nativeUsdPrice, recipients, askAboveUsd: Number(askAbove), dailyLimitUsd: Number(daily), x402, password };
}

const usd = (n: number) => `$${n.toLocaleString('en-US', { maximumFractionDigits: 2 })}`;

export function summary(a: InitAnswers, setup: InitSetup): string {
  const preset = CHAINS[a.chain] as (typeof CHAINS)[string];
  const url = `http://127.0.0.1:8787/v1/rpc/${a.name}`;
  const pays = a.recipients.length === 0 ? 'nobody yet (add addresses in the dashboard)' : a.recipients.length === 1 ? a.recipients[0] : `${a.recipients.length} addresses`;
  return [
    '',
    'Holdfast is set up in this folder.',
    '',
    `  Agent      ${a.name}, ${setup.address} on ${preset.name}`,
    `  Pays       ${pays}`,
    `  Asks you   before any payment over ${usd(a.askAboveUsd)}; never more than ${usd(a.dailyLimitUsd)} in 24 hours`,
    ...(a.x402 ? [`  x402       any service, up to ${usd(Number(a.x402.maxPaymentUsd))} a payment and ${usd(Number(a.x402.dailyLimitUsd))} in 24 hours`] : []),
    '',
    'Save these two now. They are shown once and cannot be recovered:',
    '',
    `  Dashboard token   ${setup.adminToken}`,
    `  Agent token       ${setup.agentToken}`,
    '',
    'Next:',
    '',
    `  1. Fund the agent: send it USDC, and a little ${preset.nativeSymbol} on ${preset.name} for gas, at`,
    `     ${setup.address}`,
    '  2. Start Holdfast here:',
    '     npx -y @holdfastdev/holdfast start',
    '  3. Connect your agent. For Claude Code:',
    `     claude mcp add --env HOLDFAST_URL=${url} --env HOLDFAST_TOKEN=<agent token> \\`,
    '       --transport stdio holdfast -- npx -y @holdfastdev/holdfast',
    `     Anything else: point its Ethereum RPC at ${url} and send the agent token as a bearer token.`,
    '',
    ...(setup.generatedPassword
      ? ['The key password is in .env. Back up keys/ and .env separately: together they are the agent\'s funds.']
      : ['Back up keys/ and your password separately: together they are the agent\'s funds.']),
    '',
  ].join('\n');
}

export async function main(args: string[]): Promise<void> {
  let flags: Flags;
  try {
    flags = parseFlags(args);
  } catch (err) {
    process.stderr.write(`${(err as Error).message}\n\n${HELP}`);
    process.exit(2);
  }
  if (flags.help) {
    process.stdout.write(HELP);
    return;
  }
  for (const rel of ['.env', 'config/policies.json']) {
    if (existsSync(rel)) {
      process.stderr.write(`${rel} already exists: Holdfast looks set up here. Run init in an empty folder.\n`);
      process.exit(1);
    }
  }
  try {
    const answers = args.length > 0 || !process.stdin.isTTY ? await fromFlags(flags) : await interactive();
    process.stdout.write('\nEncrypting the key…\n');
    const setup = buildSetup(answers);
    writeSetup(setup);
    process.stdout.write(summary(answers, setup));
  } catch (err) {
    process.stderr.write(`\n${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }
}
