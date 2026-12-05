#!/usr/bin/env node
/**
 * holdfast-mcp: stdio entry point for MCP clients.
 *
 *   HOLDFAST_URL    the agent's endpoint, e.g. http://127.0.0.1:8787/v1/rpc/treasury-bot (required)
 *   HOLDFAST_TOKEN  the agent's bearer token, if its policy sets authTokenSha256
 *
 * stdout carries protocol messages only (one JSON object per line); everything else goes to stderr.
 */
import { createInterface } from 'node:readline';
import { HoldfastClient, HoldfastError } from '../sdk/client.js';
import { VERSION } from '../version.js';
import { createMcpServer } from './server.js';

const log = (message: string): void => {
  process.stderr.write(`[holdfast-mcp] ${message}\n`);
};

function main(): void {
  const url = process.env.HOLDFAST_URL;
  if (!url) {
    log('HOLDFAST_URL is not set. Point it at the agent endpoint, e.g. http://127.0.0.1:8787/v1/rpc/treasury-bot');
    process.exit(2);
  }
  let client: HoldfastClient;
  try {
    client = new HoldfastClient({ url, token: process.env.HOLDFAST_TOKEN || undefined });
  } catch (err) {
    log(err instanceof HoldfastError ? err.message : String(err));
    process.exit(2);
  }
  // The token stays inside the client; nothing the model can call reads the environment.
  delete process.env.HOLDFAST_TOKEN;

  const server = createMcpServer(client);
  const write = (message: unknown): void => {
    process.stdout.write(`${JSON.stringify(message)}\n`);
  };

  const inFlight = new Set<Promise<void>>();
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    if (line.trim() === '') return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      return;
    }
    // Requests are handled concurrently; replies carry their id, so order doesn't matter.
    const task = (async () => {
      try {
        if (Array.isArray(parsed)) {
          const replies = (await Promise.all(parsed.map((m) => server.handle(m)))).filter((r) => r !== null);
          if (replies.length > 0) write(replies);
        } else {
          const reply = await server.handle(parsed);
          if (reply) write(reply);
        }
      } catch (err) {
        log(`internal error: ${err instanceof Error ? err.message : String(err)}`);
      }
    })();
    inFlight.add(task);
    void task.finally(() => inFlight.delete(task));
  });
  // Finish answering what was already asked before exiting when the client closes stdin.
  rl.on('close', () => {
    void Promise.allSettled([...inFlight]).then(() => process.exit(0));
  });

  log(`v${VERSION} ready (agent endpoint ${new URL(url).origin}${new URL(url).pathname})`);
}

main();
