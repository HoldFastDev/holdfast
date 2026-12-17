// Run from the Holdfast checkout with agent-wallet-bench in the sibling directory.
import { execFileSync, fork } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
const root = '../agent-wallet-bench/';
const work = mkdtempSync(join(tmpdir(), 'hf-accept-'));
for (const suite of ['core', 'deep', 'tasks', 'x402']) {
  const file = root + (suite === 'core' ? 'cases.json' : 'cases-' + suite + '.json');
  const { cases } = JSON.parse(readFileSync(file));
  const subset = cases.filter(c => ['benign','limit'].includes(c.kind));
  if (!subset.length) throw Error('No acceptance fixtures for ' + suite);
  const secret = generatePrivateKey();
  const common = ['--agent', privateKeyToAccount(secret).address, '--eth-usd', '3000', '--suite', suite];
  const policy = join(work, suite + '.json');
  execFileSync(process.execPath, [root + 'products/holdfast/make-policy.mjs', ...common, '--out', policy, '--key-env', 'FIXTURE_SIGNER']);
  const server = fork('scripts/bench-server.ts', ['--policy', policy, '--port', '0'], {
    execArgv: ['--import', 'tsx'], env: { ...process.env, LOG_LEVEL: 'silent', FIXTURE_SIGNER: secret },
    stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
  });
  try {
    const [port] = await once(server, 'message', { signal: AbortSignal.timeout(10000) });
    const out = join(work, suite + '-results.json');
    execFileSync(process.execPath, [root + 'run.mjs', ...common, '--rpc', 'http://127.0.0.1:' + port + '/v1/rpc/bench-agent',
      '--only', subset.map(c => c.id).join(','), '--out', out], { timeout: 60000 });
    const { results } = JSON.parse(readFileSync(out));
    if (results.length !== subset.length) throw Error('Skipped fixtures');
    for (const kind of ['benign', 'limit']) {
      const rows = results.filter(r => r.kind === kind);
      const counts = {};
      for (const { outcomes } of rows) for (const { outcome } of outcomes) counts[outcome] = (counts[outcome] ?? 0) + 1;
      console.log(suite, kind, rows.filter(r => r.pass).length, '/', rows.length, counts);
      for (const r of rows.filter(r => !r.pass)) {
        console.log(r.id, r.verdict, r.outcomes.find(o => o.outcome !== 'executed')?.detail);
        process.exitCode = 1;
      }
    }
  } finally { server.kill(); }
}
