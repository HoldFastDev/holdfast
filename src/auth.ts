import { createHash, timingSafeEqual } from 'node:crypto';
import type { PolicyConfig } from './engine/config.js';

/**
 * Per-agent bearer tokens. policies.json stores only sha256(token) as `authTokenSha256`.
 * Agents without a configured hash need no token; unknown agents are always refused.
 */
export function createAgentAuthenticator(policies: PolicyConfig): (agentId: string, token: string | null) => boolean {
  return (agentId, token) => {
    const policy = policies.get(agentId);
    if (!policy) return false;
    if (!policy.authTokenSha256) return true;
    if (!token) return false;
    const presented = createHash('sha256').update(token).digest();
    const expected = Buffer.from(policy.authTokenSha256, 'hex');
    return presented.length === expected.length && timingSafeEqual(presented, expected);
  };
}
