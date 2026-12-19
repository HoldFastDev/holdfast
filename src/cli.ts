#!/usr/bin/env node
/**
 * holdfast: the package's command.
 *
 *   holdfast          the MCP server over stdio (what MCP clients run; see docs/mcp.md)
 *   holdfast mcp      the same
 *   holdfast try      a one-minute tour on a sandbox chain: no keys, no RPC URL, no real money
 *   holdfast init     set Holdfast up in this folder for one agent
 *   holdfast start    run Holdfast from the folder init set up
 *   holdfast token    a new dashboard token for that setup
 */
import { VERSION } from './version.js';

const [command, ...rest] = process.argv.slice(2);

const usage = `Usage: holdfast [command]

  (none), mcp   Run the MCP server over stdio. Needs HOLDFAST_URL (see docs/mcp.md).
  try           Sandbox tour with a disposable wallet. Use --check for a noninteractive run.
  risk          Calculate conditional loss. --demo or --policy <file> --state <file> [--json]
  vault plan    Write the Safe transactions that cap the agent key's spending on-chain.
  init          Set Holdfast up in this folder for one agent (init --help for options).
  enroll-ledger <database> <witness>  Offline migration only. Read docs/operations.md first.
  start         Run Holdfast from the folder init set up.
  token         A new dashboard token for that setup (--viewer: a read-only one).
  --version     Print the installed version.
  help          This text.
`;

if (command === '--version' || command === '-v') {
  console.log(VERSION);
} else if (command === undefined || command === 'mcp') {
  await import('./mcp/stdio.js');
} else if (command === 'risk') {
  const { main } = await import('./cli/risk.js');
  try { await main(rest); } catch (error) {
    console.error(error instanceof SyntaxError ? 'Invalid risk JSON' : (error as Error).message);
    process.exitCode = 2;
  }
} else if (command === 'vault') {
  const { main } = await import('./cli/vault.js');
  try { await main(rest); } catch (error) {
    console.error((error as Error).message);
    process.exitCode = 2;
  }
} else if (command === 'try') {
  const { main } = await import('./cli/try.js');
  await main(rest);
} else if (command === 'init') {
  const { main } = await import('./cli/init.js');
  await main(rest);
} else if (command === 'enroll-ledger') {
  if (rest.length !== 2) throw new Error(usage);
  const { openAuthority } = await import('./store/continuity.js');
  const authority = openAuthority(rest[0]!, rest[1]!, true);
  authority.closeWitness();
  authority.db.close();
  process.stdout.write('Ledger enrolled. Retain the witness separately from database backups.\n');
} else if (command === 'start') {
  const { main } = await import('./cli/start.js');
  await main(rest);
} else if (command === 'token') {
  const { main } = await import('./cli/token.js');
  main(rest);
} else if (command === 'help' || command === '--help' || command === '-h') {
  process.stdout.write(usage);
} else {
  process.stderr.write(`Unknown command "${command}".\n\n${usage}`);
  process.exit(2);
}
