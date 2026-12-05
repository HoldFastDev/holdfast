import { config } from './config.js';
import { isJsonRpcResponse, RpcError, type JsonRpcRequest, type JsonRpcResponse } from './jsonrpc.js';
import { errorMessage, log } from './logger.js';

/**
 * Sends one JSON-RPC request to the upstream node and returns its response unchanged
 * (apart from the id, which is pinned to the caller's).
 *
 * Upstream JSON-RPC errors (e.g. code 3 "execution reverted" with revert data) are passed
 * through untouched so clients can decode them. Only transport-level failures become -32000.
 * The upstream URL is never included in errors or logs because it often embeds an API key.
 */
export async function forwardToUpstream(request: JsonRpcRequest): Promise<JsonRpcResponse> {
  let res: Response;
  try {
    res = await fetch(config.upstreamRpcUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify(request),
      signal: AbortSignal.timeout(config.upstreamTimeoutMs),
    });
  } catch (err) {
    const timedOut = (err as { name?: unknown } | null)?.name === 'TimeoutError';
    log.error('upstream.unreachable', { method: request.method, timedOut, reason: errorMessage(err) });
    throw new RpcError(timedOut ? 'Upstream RPC timed out' : 'Upstream RPC unreachable');
  }

  let body: unknown;
  try {
    body = await res.json();
  } catch {
    log.error('upstream.bad_body', { method: request.method, status: res.status });
    throw new RpcError('Upstream RPC returned a non-JSON response', { upstreamStatus: res.status });
  }

  if (!isJsonRpcResponse(body)) {
    log.error('upstream.bad_response', { method: request.method, status: res.status });
    throw new RpcError('Upstream RPC returned an invalid JSON-RPC response', { upstreamStatus: res.status });
  }

  return { ...body, id: request.id };
}
