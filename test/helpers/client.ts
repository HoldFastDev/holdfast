/** Connects a HoldfastClient to an in-memory stack through the same routes the HTTP app serves. */
import { encodeAbiParameters, toFunctionSelector, type Hex } from 'viem';
import { HoldfastClient } from '../../src/sdk/client.js';
import { USDC, type buildStack } from './stack.js';

type Stack = ReturnType<typeof buildStack>;

export interface Wire {
  /** Every request the client made: method, path and the authorization header. */
  requests: { method: string; path: string; authorization: string | null }[];
  fetch: typeof fetch;
}

export function wire(s: Stack): Wire {
  const requests: Wire['requests'] = [];
  const fetchFn = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = new URL(String(input));
    const method = init.method ?? 'GET';
    const authorization = new Headers(init.headers).get('authorization');
    requests.push({ method, path: url.pathname, authorization });
    const rpc = /^\/v1\/rpc\/([A-Za-z0-9_-]{1,64})$/.exec(url.pathname);
    if (rpc && method === 'POST') return Response.json(await s.rpc.handle(JSON.parse(String(init.body)), rpc[1]!, undefined));
    const status = /^\/v1\/rpc\/([A-Za-z0-9_-]{1,64})\/approvals\/([^/]+)$/.exec(url.pathname);
    if (status && method === 'GET') {
      const view = s.approvals.statusFor(status[1]!, status[2]!);
      return view ? Response.json({ ...view }) : Response.json({ error: 'approval not found' }, { status: 404 });
    }
    return Response.json({ error: 'not found' }, { status: 404 });
  }) as typeof fetch;
  return { requests, fetch: fetchFn };
}

export function client(s: Stack, agent = 'agent-a', w = wire(s)): HoldfastClient {
  return new HoldfastClient({ url: `http://holdfast.test/v1/rpc/${agent}`, fetch: w.fetch });
}

/** Makes the fake chain answer like the USDC contract for the agent wallet. */
export function mockUsdc(s: Stack, balance: bigint): void {
  const key = (name: string, inputs: { type: string }[] = []) =>
    `${USDC.toLowerCase()}:${toFunctionSelector({ type: 'function', name, inputs, outputs: [], stateMutability: 'view' } as never)}`;
  s.chain.reads.set(key('decimals'), encodeAbiParameters([{ type: 'uint8' }], [6]) as Hex);
  s.chain.reads.set(key('symbol'), encodeAbiParameters([{ type: 'string' }], ['USDC']) as Hex);
  s.chain.reads.set(key('balanceOf', [{ type: 'address' }]), encodeAbiParameters([{ type: 'uint256' }], [balance]) as Hex);
}
