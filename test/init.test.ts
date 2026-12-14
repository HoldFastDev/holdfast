/** holdfast init: what it writes, that Holdfast accepts it, and that the rules do what the summary says. */
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import { describe, expect, it } from 'vitest';
import { buildSetup, checkRpc, gitignoreAdditions, parseFlags, parseRecipients, summary, writeSetup, type InitAnswers } from '../src/cli/init.js';
import { missingPasswordEnvs } from '../src/cli/start.js';
import { parsePolicyConfig } from '../src/engine/config.js';
import { decryptKeystore } from '../src/signer/keystore.js';
import { BIG, buildStack, DRAIN, KEY, SMALL, TREASURY } from './helpers/stack.js';
import { client, mockUsdc } from './helpers/client.js';

const FAST = { scryptN: 1024 };
const answers = (over: Partial<InitAnswers> = {}): InitAnswers => ({
  name: 'pay-bot',
  chain: 'ethereum',
  rpcUrl: 'https://rpc.example/v2/key',
  nativeUsdPrice: '3000',
  recipients: [TREASURY],
  askAboveUsd: 100,
  dailyLimitUsd: 1000,
  x402: null,
  password: null,
  ...over,
});
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

describe('holdfast init', () => {
  it('writes an encrypted key, rules Holdfast accepts and an .env holding only hashes of the tokens', () => {
    const setup = buildSetup(answers(), KEY, FAST);
    expect(setup.address).toBe(privateKeyToAccount(KEY).address);

    const env = setup.files['.env']!;
    expect(env).toContain('UPSTREAM_RPC_URL=https://rpc.example/v2/key');
    expect(env).toContain('HOST=127.0.0.1');
    expect(env).toContain(`ADMIN_TOKEN_SHA256=${sha(setup.adminToken)}`);
    expect(env).not.toContain(setup.adminToken);
    expect(env).not.toContain(setup.agentToken);
    expect(env).toContain(`SIGNER_KEYSTORE_PASSWORD=${setup.generatedPassword}`);

    const keystore = JSON.parse(setup.files['keys/pay-bot.json']!);
    expect(decryptKeystore(keystore, setup.generatedPassword!)).toBe(KEY);
    expect(setup.files['keys/pay-bot.json']).not.toContain(KEY.slice(2));

    const policy = parsePolicyConfig(JSON.parse(setup.files['config/policies.json']!)).get('pay-bot')!;
    expect(policy).toMatchObject({ chainId: 1, softLimitUsd: 100_000_000n, dailyLimitUsd: 1_000_000_000n, authTokenSha256: sha(setup.agentToken) });
    expect(policy.signer).toEqual({ type: 'keystore', path: 'keys/pay-bot.json', passwordEnv: 'SIGNER_KEYSTORE_PASSWORD' });
  });

  it('turns on x402 with its own limits when asked', () => {
    const a = answers({ x402: { maxPaymentUsd: '0.25', dailyLimitUsd: '5' } });
    const setup = buildSetup(a, KEY, FAST);
    const policy = parsePolicyConfig(JSON.parse(setup.files['config/policies.json']!)).get('pay-bot')!;
    expect(policy.x402).toEqual({ maxPaymentUsd: 250_000n, dailyLimitUsd: 5_000_000n });
    expect(summary(a, setup)).toContain('x402       any service, up to $0.25 a payment and $5 in 24 hours');
    expect(parsePolicyConfig(JSON.parse(buildSetup(answers(), KEY, FAST).files['config/policies.json']!)).get('pay-bot')!.x402).toBeNull();
  });

  it('does not store a password the owner chose', () => {
    const setup = buildSetup(answers({ password: 'correct horse battery' }), KEY, FAST);
    expect(setup.generatedPassword).toBeNull();
    expect(setup.files['.env']).not.toContain('SIGNER_KEYSTORE_PASSWORD');
    expect(decryptKeystore(JSON.parse(setup.files['keys/pay-bot.json']!), 'correct horse battery')).toBe(KEY);
  });

  it('gives rules that pay the listed address, refuse others and hold payments over the limit', async () => {
    const doc = JSON.parse(buildSetup(answers(), KEY, FAST).files['config/policies.json']!);
    const { signer: _s, agentAddress: _a, authTokenSha256: _t, ...rules } = doc.agents['pay-bot'];
    const s = buildStack({ policy: rules });
    mockUsdc(s, 10_000_000_000n);
    const c = client(s);
    expect((await c.sendTransaction(SMALL)).status).toBe('sent');
    expect((await c.sendTransaction(DRAIN)).status).toBe('blocked');
    expect((await c.sendTransaction(BIG)).status).toBe('held');
  });

  it('with no addresses listed, the agent can pay nobody', async () => {
    const doc = JSON.parse(buildSetup(answers({ recipients: [] }), KEY, FAST).files['config/policies.json']!);
    const { signer: _s, agentAddress: _a, authTokenSha256: _t, ...rules } = doc.agents['pay-bot'];
    const s = buildStack({ policy: rules });
    mockUsdc(s, 10_000_000_000n);
    expect((await client(s).sendTransaction(SMALL)).status).toBe('blocked');
  });

  it('never overwrites, keeps secrets private and keeps them out of git', () => {
    const dir = mkdtempSync(join(tmpdir(), 'hf-init-'));
    writeFileSync(join(dir, '.gitignore'), 'node_modules\n');
    const setup = buildSetup(answers(), KEY, FAST);
    writeSetup(setup, dir);
    expect(readFileSync(join(dir, '.gitignore'), 'utf8')).toBe('node_modules\n\n# Holdfast: secrets and state\n.env\nkeys/\ndata/\n');
    if (process.platform !== 'win32') expect(statSync(join(dir, 'keys/pay-bot.json')).mode & 0o077).toBe(0);
    expect(() => writeSetup(buildSetup(answers(), KEY, FAST), dir)).toThrow(/already exists/);
    expect(gitignoreAdditions('.env\nkeys/\ndata/\n')).toBe('');

    // start: knows which password to ask for, and that a set one needs no asking.
    const policyPath = join(dir, 'config/policies.json');
    expect(missingPasswordEnvs(policyPath, {})).toEqual(['SIGNER_KEYSTORE_PASSWORD']);
    expect(missingPasswordEnvs(policyPath, { SIGNER_KEYSTORE_PASSWORD: 'x' })).toEqual([]);
  });

  it('checks the RPC serves the chosen chain', async () => {
    const answer = (result: unknown) => (async () => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result }))) as unknown as typeof fetch;
    expect(await checkRpc('https://x', 8453, answer('0x2105'))).toBeNull();
    expect(await checkRpc('https://x', 8453, answer('0x1'))).toBe('That RPC serves chain 1, not 8453.');
    expect(await checkRpc('https://x', 8453, (async () => { throw new Error('down'); }) as unknown as typeof fetch)).toBe('Could not reach that RPC.');
  });

  it('reads amounts the way people type them', async () => {
    const { parseUsd } = await import('../src/cli/init.js');
    expect(parseUsd('.50')).toBe('0.50');
    expect(parseUsd('0.5')).toBe('0.5');
    expect(parseUsd('$250')).toBe('250');
    expect(parseUsd(' 1,000 ')).toBe('1000');
    expect(parseUsd('3,200.50')).toBe('3200.50');
    for (const bad of ['', '0', '-5', 'abc', '1.234', '1,00', '.']) expect(parseUsd(bad)).toBeNull();
  });

  it('reads flags and addresses, and refuses bad ones', () => {
    expect(parseFlags(['--name', 'a', '--pay', TREASURY, '--pay=0x0000000000000000000000000000000000000001', '--yes'])).toEqual({
      name: 'a',
      pay: [TREASURY, '0x0000000000000000000000000000000000000001'],
      yes: true,
    });
    expect(() => parseFlags(['--chain'])).toThrow(/needs a value/);
    expect(parseRecipients(`${TREASURY.toLowerCase()}, ${TREASURY}`)).toEqual([TREASURY]);
    expect(parseRecipients('0x1234')).toBe('0x1234 is not an address.');
  });

  it('prints the address, both tokens and the next steps', () => {
    const a = answers();
    const setup = buildSetup(a, KEY, FAST);
    const text = summary(a, setup);
    expect(text).toContain(setup.address);
    expect(text).toContain(setup.adminToken);
    expect(text).toContain(setup.agentToken);
    expect(text).toContain('npx -y @holdfastdev/holdfast start');
    expect(text).toContain('http://127.0.0.1:8787/v1/rpc/pay-bot');
  });
});

describe('holdfast token', () => {
  it('replaces the token hash in .env, or adds it', async () => {
    const { setEnvLine } = await import('../src/cli/token.js');
    expect(setEnvLine('A=1\nADMIN_TOKEN_SHA256=old\nB=2\n', 'ADMIN_TOKEN_SHA256', 'new', 'x')).toBe('A=1\nADMIN_TOKEN_SHA256=new\nB=2\n');
    expect(setEnvLine('A=1', 'VIEWER_TOKEN_SHA256', 'h', 'Read-only')).toBe('A=1\n\n# Read-only\nVIEWER_TOKEN_SHA256=h\n');
  });
});
