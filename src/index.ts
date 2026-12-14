import { serve } from '@hono/node-server';
import { config } from './config.js';
import { log } from './logger.js';
import { startTelegramPolling } from './notifications/telegram.js';
import { buildRuntime } from './runtime.js';

const runtime = buildRuntime();
try {
  await runtime.verifySigners();
} catch (err) {
  // Fail closed: never serve with a signer that can't sign for its agent.
  log.error('signer.verification_failed', { reason: err instanceof Error ? err.message : String(err) });
  process.exit(1);
}

const server = serve({ fetch: runtime.app.fetch, port: config.port, hostname: config.host }, (info) => {
  const shown = config.host === '0.0.0.0' || config.host === '::' ? 'localhost' : config.host.includes(':') ? `[${config.host}]` : config.host;
  log.info('server.started', { host: config.host, port: info.port, endpoint: `http://${shown}:${info.port}/v1/rpc/:agentId` });
});

if (runtime.telegram) startTelegramPolling(runtime.telegram.bot);

function shutdown(signal: NodeJS.Signals): void {
  log.info('server.stopping', { signal });
  runtime.queue.dispose();
  runtime.dispose();
  void runtime.telegram?.bot.stop();
  server.close((err) => {
    try {
      runtime.db.close();
    } catch {
      // already closed
    }
    if (err) {
      log.error('server.close_failed', { reason: err.message });
      process.exit(1);
    }
    process.exit(0);
  });
  // Don't hang forever on keep-alive connections.
  setTimeout(() => process.exit(0), 5_000).unref();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
