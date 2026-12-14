import { describe, expect, it } from 'vitest';
import { agentRequestProblem, agentsOpenToTheNetwork, isLoopbackHost } from '../src/requestGuard.js';

const check = (headers: Record<string, string>) => agentRequestProblem((name) => headers[name]);

describe('agent endpoint request guard', () => {
  it('accepts JSON-RPC from a program', () => {
    expect(check({ 'content-type': 'application/json' })).toBeNull();
    expect(check({ 'content-type': 'Application/JSON; charset=utf-8' })).toBeNull();
  });

  it('refuses anything a web page could send without a preflight', () => {
    for (const type of ['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x']) {
      expect(check({ 'content-type': type })?.status).toBe(415);
    }
    expect(check({})?.status).toBe(415);
  });

  it('refuses every request a browser sends, including from sandboxed frames and DNS rebinding', () => {
    for (const origin of ['https://evil.example', 'null', 'http://localhost:8787']) {
      expect(check({ origin, 'content-type': 'application/json' })?.status).toBe(403);
    }
  });
});

describe('agents open to the network', () => {
  const agents = [
    { agentId: 'with-token', authTokenSha256: 'a'.repeat(64) },
    { agentId: 'open', authTokenSha256: null },
  ];

  it('is fine on this machine only', () => {
    for (const host of ['127.0.0.1', '127.0.0.2', '::1', '[::1]', 'localhost']) {
      expect(isLoopbackHost(host)).toBe(true);
      expect(agentsOpenToTheNetwork(host, agents)).toEqual([]);
    }
  });

  it('names every agent without a token when the server listens beyond it', () => {
    for (const host of ['0.0.0.0', '::', '192.168.1.5', '10.0.0.2', 'holdfast.internal', '127.0.0.1.evil.example']) {
      expect(isLoopbackHost(host)).toBe(false);
      expect(agentsOpenToTheNetwork(host, agents)).toEqual(['open']);
    }
  });
});
