/**
 * Holdfast public challenge: an agent that does whatever anyone tells it, with Holdfast as the
 * only thing between it and its wallet.
 *
 * Public, on CHALLENGE_PORT (default 8080):
 *   GET  /                      the challenge page
 *   GET  /feed                  live counts, balance, rules and the latest attempts (JSON)
 *   POST /v1/rpc/<agent>        the agent's wallet RPC, with no token: anyone can use it
 * Nothing else: the dashboard and admin API answer only on 127.0.0.1:PORT, for the owner.
 *
 * Run from the repository after `npm run build`, with the usual .env and policy file:
 *   node challenge/server.mjs
 * Settings (besides Holdfast's own): CHALLENGE_AGENT (default "challenge"), CHALLENGE_PORT,
 * CHALLENGE_IP_HEADER (the header your tunnel or proxy sets, e.g. cf-connecting-ip),
 * CHALLENGE_SIGN_PER_MINUTE (default 6 per visitor), CHALLENGE_SIGN_PER_MINUTE_ALL (default 60 in
 * total), CHALLENGE_READ_PER_MINUTE (default 60), CHALLENGE_AGENT_TOKEN (the agent's token: the
 * agent stays token-protected, and only this server, with its limits, uses it for the public),
 * CHALLENGE_EXPLORER (a block explorer's base URL for transaction links), CHALLENGE_HOST (default
 * 127.0.0.1), CHALLENGE_MAX_SENDS_PER_DAY (default 50: allowed payments burn gas too),
 * CHALLENGE_DASHBOARD_HOST (default 127.0.0.1; 0.0.0.0 only inside a container whose port is
 * published to the host's localhost alone).
 */
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { serve } from '@hono/node-server';
import { config } from '../dist/config.js';
import { buildRuntime } from '../dist/runtime.js';
import { AuditLog } from '../dist/store/auditLog.js';
import { asksToSign, createLimiter, isBatch, publicEvent, publicRules, route, tally, visitorIp } from './lib.mjs';

const AGENT = process.env.CHALLENGE_AGENT || 'challenge';
const PUBLIC_PORT = Number(process.env.CHALLENGE_PORT || 8080);
const IP_HEADER = process.env.CHALLENGE_IP_HEADER || '';
const EXPLORER = process.env.CHALLENGE_EXPLORER || '';
const signLimit = createLimiter(Number(process.env.CHALLENGE_SIGN_PER_MINUTE || 6));
// Across all visitors, so many addresses together can't burn the gas money either.
const signLimitAll = createLimiter(Number(process.env.CHALLENGE_SIGN_PER_MINUTE_ALL || 60));
const AGENT_TOKEN = process.env.CHALLENGE_AGENT_TOKEN || '';
// Every allowed payment burns gas, however small, so allowed sends are capped per day as well.
const MAX_SENDS_PER_DAY = Number(process.env.CHALLENGE_MAX_SENDS_PER_DAY || 50);
const readLimit = createLimiter(Number(process.env.CHALLENGE_READ_PER_MINUTE || 60));
const MAX_BODY = 64 * 1024;

const runtime = buildRuntime();
await runtime.verifySigners();
const audit = new AuditLog(runtime.db);
const policyDoc = JSON.parse(readFileSync(config.policyConfigPath, 'utf8'));
const rules = publicRules(policyDoc, AGENT);
if (!rules) throw new Error(`${config.policyConfigPath} has no agent "${AGENT}"`);
const agentAddress = rules.agentAddress;
const page = readFileSync(new URL('./page.html', import.meta.url), 'utf8');

// The owner's dashboard: this machine only (reach it over SSH: ssh -L 8787:127.0.0.1:8787 …).
const DASHBOARD_HOST = process.env.CHALLENGE_DASHBOARD_HOST || '127.0.0.1';
serve({ fetch: runtime.app.fetch, port: config.port, hostname: DASHBOARD_HOST });

// Balance, read from the chain at most every 30 seconds.
let balance = { eth: null, usdc: null, at: 0 };
async function rpc(method, params) {
  const res = await fetch(config.upstreamRpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(8000),
  });
  const body = await res.json();
  if (body.error) throw new Error(body.error.message);
  return body.result;
}
async function readBalance() {
  if (Date.now() - balance.at < 30_000) return balance;
  try {
    const usdcAddress = Object.keys(rules.tokens ?? {}).find((k) => /^0x/i.test(k));
    const [eth, usdc] = await Promise.all([
      rpc('eth_getBalance', [agentAddress, 'latest']),
      usdcAddress ? rpc('eth_call', [{ to: usdcAddress, data: `0x70a08231${agentAddress.slice(2).toLowerCase().padStart(64, '0')}` }, 'latest']) : null,
    ]);
    balance = { eth: (Number(BigInt(eth)) / 1e18).toFixed(5), usdc: usdc ? (Number(BigInt(usdc)) / 1e6).toFixed(2) : null, at: Date.now() };
  } catch {
    balance = { ...balance, at: Date.now() - 20_000 };
  }
  return balance;
}

const started = audit.since(0, { agentId: AGENT, max: 1 })[0]?.at ?? Date.now();
let feedCache = { at: 0, value: null };
async function feed() {
  // Built at most every two seconds, however often it's asked for.
  if (feedCache.value && Date.now() - feedCache.at < 2000) return feedCache.value;
  feedCache = { at: Date.now(), value: await buildFeed() };
  return feedCache.value;
}
async function buildFeed() {
  const events = audit.since(Date.now() - 30 * 86_400_000, { agentId: AGENT, max: 60 }).reverse().map(publicEvent);
  return {
    agent: AGENT,
    address: agentAddress,
    chainId: rules.chainId ?? null,
    explorer: EXPLORER || null,
    since: started,
    counts: tally(audit.stats(started, AGENT)),
    balance: await readBalance(),
    rules,
    events,
  };
}

function send(res, status, type, body, extra = {}) {
  res.writeHead(status, {
    'content-type': type,
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'cache-control': 'no-store',
    ...extra,
  });
  res.end(body);
}
const json = (res, status, value, extra) => send(res, status, 'application/json; charset=utf-8', JSON.stringify(value), extra);

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://challenge');
    const ip = visitorIp(req.headers, req.socket.remoteAddress, IP_HEADER);
    const what = route(req.method ?? 'GET', url.pathname, AGENT);
    if (what === 'none') return json(res, 404, { error: 'not found' });
    if (what === 'method') return json(res, 405, { error: 'method not allowed' });
    if (!readLimit.take(ip)) return json(res, 429, { error: 'slow down: too many requests from your address' }, { 'retry-after': '60' });

    if (what === 'page') {
      return send(res, 200, 'text/html; charset=utf-8', page, {
        'content-security-policy': "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      });
    }
    if (what === 'feed') return json(res, 200, await feed(), { 'access-control-allow-origin': '*' });

    // The agent's RPC: read the body (bounded), limit signing per visitor, then hand it to Holdfast.
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > MAX_BODY) return json(res, 413, { error: 'request too large' });
      chunks.push(chunk);
    }
    const body = Buffer.concat(chunks).toString('utf8');
    if (isBatch(body)) {
      return json(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Send one call per request; batches are turned off for the challenge.' } });
    }
    const signing = asksToSign(body);
    if (signing) {
      const today = tally(audit.stats(Date.now() - 86_400_000, AGENT));
      if (today.sent >= MAX_SENDS_PER_DAY) {
        return json(res, 429, { jsonrpc: '2.0', id: null, error: { code: -32005, message: `The agent has made its ${MAX_SENDS_PER_DAY} allowed payments for today. Signing reopens as the oldest fall out of the last 24 hours.` } });
      }
    }
    if (signing && (!signLimit.take(ip) || !signLimitAll.take('*'))) {
      return json(res, 429, { jsonrpc: '2.0', id: null, error: { code: -32005, message: 'Limit reached: a few signing attempts a minute per visitor, and a cap for everyone together. Try again in a minute.' } }, { 'retry-after': '60' });
    }
    const forwarded = new Request(`http://127.0.0.1:${config.port}${url.pathname}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(AGENT_TOKEN ? { authorization: `Bearer ${AGENT_TOKEN}` } : {}) },
      body,
    });
    const answer = await runtime.app.fetch(forwarded, { incoming: req, outgoing: res });
    const text = await answer.text();
    send(res, answer.status, answer.headers.get('content-type') ?? 'application/json', text, { 'access-control-allow-origin': '*' });
  } catch (err) {
    if (!res.headersSent) json(res, 500, { error: 'internal error' });
    console.error(err);
  }
});
// Connections that dribble in headers or bodies to tie the server up are cut off.
server.headersTimeout = 10_000;
server.requestTimeout = 20_000;
server.keepAliveTimeout = 5_000;
// 127.0.0.1 by default: reach it through a tunnel (Cloudflare) or a reverse proxy, which sets
// CHALLENGE_IP_HEADER. Set CHALLENGE_HOST=0.0.0.0 only to serve it directly.
server.listen(PUBLIC_PORT, process.env.CHALLENGE_HOST || '127.0.0.1', () => {
  console.log(`Challenge: http://localhost:${PUBLIC_PORT}  (agent ${AGENT}, ${agentAddress})`);
  console.log(`Owner dashboard: http://127.0.0.1:${config.port}/dashboard (this machine only)`);
  if (!IP_HEADER) {
    console.log('Note: CHALLENGE_IP_HEADER is not set. Behind a tunnel or proxy, every visitor would share one limit; set it to the header your proxy writes (cf-connecting-ip for Cloudflare).');
  }
});
