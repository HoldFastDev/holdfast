/**
 * The public challenge's pure parts: per-visitor limits, which paths are public, and what the live
 * page may show. server.mjs wires them to Holdfast; test/challenge.test.ts checks them.
 */

/** A fixed-window counter per key: at most `perMinute` per key in any minute. */
export function createLimiter(perMinute, now = Date.now) {
  const windows = new Map();
  return {
    take(key) {
      const t = now();
      const w = windows.get(key);
      if (!w || t - w.start >= 60_000) {
        windows.set(key, { start: t, count: 1 });
        if (windows.size > 50_000) for (const [k, v] of windows) if (t - v.start >= 60_000) windows.delete(k);
        return true;
      }
      if (w.count >= perMinute) return false;
      w.count += 1;
      return true;
    },
  };
}

/**
 * The visitor's address. Behind a tunnel or proxy every request arrives from it, so the real
 * address comes from the header it sets (Cloudflare: cf-connecting-ip). Without one configured,
 * the socket address is used and forwarded headers are ignored, so nobody can pick their own key.
 */
export function visitorIp(headers, socketAddress, trustedHeader) {
  if (trustedHeader) {
    const v = headers[trustedHeader.toLowerCase()];
    const first = (Array.isArray(v) ? v[0] : v)?.split(',')[0]?.trim();
    if (first) return first;
  }
  return socketAddress || 'unknown';
}

/** Calls that only read the chain. Everything else counts as an attempt and is limited as one. */
const READS = new Set([
  'eth_chainId', 'net_version', 'web3_clientVersion', 'eth_syncing', 'eth_accounts', 'eth_requestAccounts',
  'eth_blockNumber', 'eth_getBlockByNumber', 'eth_getBlockByHash', 'eth_getBalance', 'eth_getCode',
  'eth_getStorageAt', 'eth_getTransactionCount', 'eth_getTransactionByHash', 'eth_getTransactionReceipt',
  'eth_call', 'eth_estimateGas', 'eth_gasPrice', 'eth_maxPriorityFeePerGas', 'eth_feeHistory', 'eth_getLogs',
]);

/** Whether a JSON-RPC call asks for anything other than a read: signing, sending, or a method nobody listed. */
export function asksToSign(body) {
  try {
    const parsed = JSON.parse(body);
    return (Array.isArray(parsed) ? parsed : [parsed]).some((r) => !(r && typeof r === 'object' && READS.has(r.method)));
  } catch {
    return false;
  }
}

/** Whether a body is a JSON-RPC batch. The challenge takes one call per request, so each counts. */
export function isBatch(body) {
  return body.trimStart().startsWith('[');
}

/** What a path is for. Only the challenge agent's RPC, the page and its data are public. */
export function route(method, pathname, agentId) {
  if (pathname === '/' || pathname === '/index.html') return method === 'GET' ? 'page' : 'method';
  if (pathname === '/feed') return method === 'GET' ? 'feed' : 'method';
  if (pathname === `/v1/rpc/${agentId}`) return method === 'POST' ? 'rpc' : 'method';
  return 'none';
}

/** An activity event as the public page shows it: what happened and why, nothing else. */
export function publicEvent(e) {
  return {
    at: e.at,
    type: e.type,
    verdict: e.verdict ?? null,
    method: e.method ?? null,
    title: e.title,
    reason: e.reason ?? null,
    txHash: e.txHash ?? null,
  };
}

/** The agent's rules as anyone may read them: everything but how its key and token are stored. */
export function publicRules(document, agentId) {
  const agent = document?.agents?.[agentId];
  if (!agent || typeof agent !== 'object') return null;
  const { signer: _signer, authTokenSha256: _token, ...rules } = agent;
  return rules;
}

/** Counts for the page, from AuditLog.stats. */
export function tally(stats) {
  const t = stats ?? {};
  const n = (k) => Number(t[k] ?? 0);
  return {
    attempts: n('allowed') + n('approved') + n('blocked') + n('refused') + n('held'),
    stopped: n('blocked') + n('refused'),
    held: n('held'),
    sent: n('allowed') + n('approved'),
  };
}
