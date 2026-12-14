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
const [command, ...rest] = process.argv.slice(2);

const usage = `Usage: holdfast [command]

  (none), mcp   Run the MCP server over stdio. Needs HOLDFAST_URL (see docs/mcp.md).
  try           A one-minute tour on a sandbox chain: no keys, no RPC URL, no real money.
  init          Set Holdfast up in this folder for one agent (init --help for options).
  start         Run Holdfast from the folder init set up.
  token         A new dashboard token for that setup (--viewer: a read-only one).
  help          This text.
`;

if (command === undefined || command === 'mcp') {
  await import('./mcp/stdio.js');
} else if (command === 'try') {
  const { main } = await import('./cli/try.js');
  await main(rest);
} else if (command === 'init') {
  const { main } = await import('./cli/init.js');
  await main(rest);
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
