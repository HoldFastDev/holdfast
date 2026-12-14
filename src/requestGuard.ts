/**
 * The agent endpoint answers programs, never web pages. Without these checks, any site the owner
 * visits could post to http://127.0.0.1:8787/v1/rpc/<agent> as a "simple" cross-site request (no
 * preflight, e.g. text/plain) and drive an agent that has no token, or reach it by DNS rebinding.
 * Browsers always send Origin on such requests and can't send application/json without a CORS
 * preflight, which Holdfast never grants. Agents (viem, ethers, the Holdfast SDK) send neither problem.
 */
export interface RequestProblem {
  status: 403 | 415;
  message: string;
}

export function agentRequestProblem(header: (name: string) => string | undefined): RequestProblem | null {
  if (header('origin') !== undefined) {
    return {
      status: 403,
      message: 'Requests from web pages are refused: call Holdfast from the agent process, not from a browser',
    };
  }
  const type = header('content-type')?.split(';')[0]?.trim().toLowerCase();
  if (type !== 'application/json') {
    return { status: 415, message: 'Send JSON-RPC with Content-Type: application/json' };
  }
  return null;
}

/** Whether a listen address is reachable only from this machine. */
export function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '::1' || /^127(\.\d{1,3}){3}$/.test(h);
}

/**
 * Agents anyone on the network could drive: no token, on a server that listens beyond this machine.
 * Holdfast refuses to start with any (unless ALLOW_AGENTS_WITHOUT_TOKEN is set).
 */
export function agentsOpenToTheNetwork(host: string, agents: Iterable<{ agentId: string; authTokenSha256: string | null }>): string[] {
  if (isLoopbackHost(host)) return [];
  return [...agents].filter((a) => !a.authTokenSha256).map((a) => a.agentId);
}
