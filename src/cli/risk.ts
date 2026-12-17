import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parsePolicyConfig } from '../engine/config.js';

const horizons = [1, 24, 168] as const;
const kinds = ['pending', 'allowance', 'permit', 'delegation', 'swap', 'fee', 'other'];
const money = (n: bigint) => (n / 1000000n).toLocaleString('en-US') + '.' +
  (n % 1000000n).toString().padStart(6, '0').replace(/0{1,4}$/, '');
const hash = (text: string) => createHash('sha256').update(text).digest('hex');

function fields(input: unknown, keys: string): Record<string, unknown> {
  if (!input || typeof input !== 'object' || Array.isArray(input) ||
      Object.keys(input).sort().join(' ') !== keys.split(' ').sort().join(' ')) {
    throw new Error('Expected exactly these risk profile fields: ' + keys);
  }
  return input as Record<string, unknown>;
}

function usd(value: unknown): bigint {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,77})(\.[0-9]{1,6})?$/.test(value)) {
    throw new Error('Use nonnegative USD strings with at most six decimal places');
  }
  const [whole, part = ''] = value.split('.');
  return BigInt(whole!) * 1000000n + BigInt(part.padEnd(6, '0'));
}

function entries(items: unknown, keys: string) {
  if (!Array.isArray(items)) throw new Error('Expected a risk inventory array');
  const seen = new Set<string>();
  return items.map(item => {
    const row = fields(item, keys);
    if (typeof row.id !== 'string' || !/^[a-zA-Z0-9_-]{1,96}$/.test(row.id) || seen.has(row.id)) {
      throw new Error('Invalid or duplicate risk inventory ID');
    }
    seen.add(row.id);
    return row;
  });
}

export function calculate(policy: unknown, state: unknown, config?: unknown) {
  const p = fields(policy, 'schema agents sharedDailyUsd newApprovalsUsd extraFeesUsd ownerExceptionsUsd');
  const s = fields(state, 'schema snapshot complete environment assetsUsd rights agentDebtUsd hostDebtUsd');
  if (p.schema !== 'holdfast-risk/1' || s.schema !== p.schema ||
      typeof s.snapshot !== 'string' || !/^[a-zA-Z0-9_-]{1,96}$/.test(s.snapshot) ||
      typeof s.complete !== 'boolean') throw new Error('Invalid risk profile or snapshot');
  const agents = entries(p.agents, 'id dailyUsd');
  const rights = entries(s.rights, 'id kind grossUsd');
  const daily = agents.reduce((sum, a) => sum + usd(a.dailyUsd), 0n);
  if (config !== undefined) {
    const actual = parsePolicyConfig(config);
    if (actual.size !== agents.length || agents.some(a => actual.get(String(a.id))?.dailyLimitUsd !== usd(a.dailyUsd))) {
      throw new Error('Risk agent IDs or daily limits differ from the supplied runtime configuration');
    }
  }
  const shared = usd(p.sharedDailyUsd);
  const assets = usd(s.assetsUsd);
  const reasons: string[] = [];
  if (!s.complete) reasons.push('Incomplete inventory');
  if (s.environment !== 'fixed-usd-closed-key') reasons.push('Unsupported environment');
  if (!agents.length) reasons.push('No authorization identities supplied');
  let independent = 0n;
  for (const r of rights) {
    if (typeof r.kind !== 'string' || !kinds.includes(r.kind) || r.grossUsd === null) {
      reasons.push('Unbounded or unsupported right ' + String(r.id));
    } else independent += usd(r.grossUsd);
  }
  const cap = (value: unknown) => value === null ? null : usd(value);
  const approvals = cap(p.newApprovalsUsd);
  const fees = cap(p.extraFeesUsd);
  const exceptions = cap(p.ownerExceptionsUsd);
  const debt = cap(s.agentDebtUsd);
  const hostDebt = cap(s.hostDebtUsd);
  const hostReasons = [...reasons];
  if (hostDebt === null || debt === null || hostDebt < debt) hostReasons.push('Missing or inconsistent host liabilities');
  const agentReasons = [...reasons];
  if (approvals === null) agentReasons.push('Unknown approval creation');
  if (fees === null) agentReasons.push('Unknown additional fees');
  if (debt === null) agentReasons.push('Unknown agent liabilities');

  function result(total: bigint, issues: string[]) {
    return issues.length ? { status: 'unknown', microUsd: null, reasons: issues } :
      { status: total === 0n ? 'exact zero' : 'upper bound', microUsd: total.toString(), reasons: [] };
  }
  return {
    schema: 'holdfast-risk/1', snapshot: s.snapshot, agents: agents.length, rights: rights.length,
    checkedRuntimeLimits: config !== undefined,
    assumptions: [
      'Half-open horizons starting at the snapshot. No automatic limit resets or new identities.',
      'Complete trusted snapshot, fixed USD values, closed treasury and no unlisted effects',
      'Rolling 24h gross limits per identity, stable policy and monotonic time',
      'Managed fees included once; additional caps cover the entire seven days',
      'Host controls the treasury key. Owner exceptions are incremental, including liabilities.',
    ],
    dailyMicroUsd: daily.toString(), sharedDailyMicroUsd: shared.toString(),
    assetsMicroUsd: assets.toString(),
    additionalMicroUsd: {
      approvals: approvals?.toString() ?? null, fees: fees?.toString() ?? null,
      agentDebt: debt?.toString() ?? null, hostDebt: hostDebt?.toString() ?? null,
      owner: exceptions?.toString() ?? null,
    },
    independentMicroUsd: reasons.length ? null : independent.toString(),
    partition: agentReasons.length ? 'unknown' : daily <= shared ?
      (agents.length === 1 ? 'local daily limit' : 'partitioned daily rights fit') :
      'shared limit requires coordination or smaller allocations',
    horizons: horizons.map(hours => {
      // Old transactions may settle after their original admission window has elapsed.
      const fresh = BigInt(Math.ceil(hours / 24)) * daily;
      const gross = independent + fresh + (approvals ?? 0n) + (fees ?? 0n);
      const agent = (gross < assets ? gross : assets) + (debt ?? 0n);
      return {
        hours, freshMicroUsd: fresh.toString(),
        agent: result(agent, agentReasons),
        withOwner: result(agent + (exceptions ?? 0n),
          exceptions === null ? [...agentReasons, 'Unknown owner exceptions'] : agentReasons),
        host: result(assets + (hostDebt ?? 0n), hostReasons),
      };
    }),
  };
}

export async function main(args: string[]) {
  const options = new Map<string, string>();
  let json = false;
  if (args.length === 1 && args[0] === '--demo') {
    const { tryPolicy } = await import('./try.js');
    const load = (name: string) => JSON.parse(readFileSync(new URL('../../examples/risk/' + name + '.json', import.meta.url), 'utf8'));
    const policy = load('policy');
    const config = tryPolicy('0x1111111111111111111111111111111111111111');
    console.log('Synthetic $1,000,000 treasury  |  $5,000 rolling daily limit  |  $1,000 owner exception');
    for (const name of ['clean', 'pending']) render(calculate(policy, load(name), config));
    return;
  }
  for (let i = 0; i < args.length; i++) {
    const key = args[i]!;
    if (key === '--json' && !json) { json = true; continue; }
    const path = args[++i];
    if (!path || path.startsWith('--') || !['--policy', '--state', '--config'].includes(key) || options.has(key)) {
      throw new Error('Usage: holdfast risk --policy <file> --state <file> [--config <runtime.json>] [--json]');
    }
    options.set(key, path);
  }
  if (!options.has('--policy') || !options.has('--state')) throw new Error('Both --policy and --state are required');
  const policy = readFileSync(options.get('--policy')!, 'utf8');
  const state = readFileSync(options.get('--state')!, 'utf8');
  const config = options.has('--config') ? readFileSync(options.get('--config')!, 'utf8') : undefined;
  const output = {
    policySha256: hash(policy), stateSha256: hash(state), configSha256: config === undefined ? null : hash(config),
    ...calculate(JSON.parse(policy), JSON.parse(state), config === undefined ? undefined : JSON.parse(config)),
  };
  if (json) console.log(JSON.stringify(output, null, 2));
  else render(output);
  if (output.horizons.some(h => [h.agent, h.host, h.withOwner].some(x => x.microUsd === null))) process.exitCode = 2;
}

function render(output: ReturnType<typeof calculate>) {
  const show = (r: { microUsd: string | null }) => r.microUsd === null ? 'unknown' : '$' + money(BigInt(r.microUsd));
  const rights = show({ microUsd: output.independentMicroUsd });
  console.log('\nConditional upper bounds  |  ' + output.snapshot + '  |  Existing rights ' + rights);
  console.log(['Hours', 'Agent', 'With owner', 'Host key'].map(x => x.padStart(17)).join(''));
  const reasons = new Set<string>();
  for (const row of output.horizons) {
    const cells = [row.agent, row.withOwner, row.host];
    console.log([String(row.hours), ...cells.map(show)].map(x => x.padStart(17)).join(''));
    for (const cell of cells) for (const reason of cell.reasons) reasons.add(reason);
  }
  console.log('Daily allocation: ' + output.partition);
  console.log('Fixed values, closed funding, complete inputs required. No live wallet inspection.');
  for (const reason of reasons) console.log('Unknown: ' + reason);
}
