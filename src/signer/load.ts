import type { PolicyConfig } from '../engine/config.js';
import { log } from '../logger.js';
import { loadSigner, secretEnvsOf, SignerConfigError, type AgentSigner } from './signer.js';

/**
 * Loads every firewall-held key named in the policy file. Fails closed: a missing password, a wrong
 * password or a key that isn't the policy's agentAddress stops startup. Afterwards the secrets are
 * removed from `env`, so they don't linger for child processes or crash dumps.
 */
export function loadAgentSigners(
  policies: PolicyConfig,
  env: NodeJS.ProcessEnv = process.env,
  baseDir: string = process.cwd(),
): Map<string, AgentSigner> {
  const signers = new Map<string, AgentSigner>();
  for (const [agentId, policy] of policies) {
    if (!policy.signer) continue;
    const signer = loadSigner(policy.signer, env, baseDir, policy.agentAddress);
    if (signer.address.toLowerCase() !== policy.agentAddress.toLowerCase()) {
      throw new SignerConfigError(`agents.${agentId}.signer: key is for ${signer.address}, but agentAddress is ${policy.agentAddress}`);
    }
    if (policy.signer.type === 'privateKeyEnv') {
      log.warn('signer.plaintext_key', { agentId, address: signer.address, advice: 'use a keystore file (npm run keys:new) outside of demos' });
    }
    log.info('signer.loaded', { agentId, address: signer.address, source: policy.signer.type });
    signers.set(agentId, signer);
  }
  for (const policy of policies.values()) if (policy.signer) for (const name of secretEnvsOf(policy.signer)) delete env[name];
  return signers;
}

/**
 * Remote signers (KMS, Turnkey) prove at startup that the service holds each agent's key and that
 * the credentials can sign. Any failure stops startup: Holdfast never runs with a signer it can't use.
 */
export async function verifyAgentSigners(signers: ReadonlyMap<string, AgentSigner>): Promise<void> {
  for (const [agentId, signer] of signers) {
    if (!signer.verify) continue;
    try {
      await signer.verify();
    } catch (err) {
      throw new SignerConfigError(`agents.${agentId}.signer: ${err instanceof Error ? err.message : String(err)}`);
    }
    log.info('signer.verified', { agentId, address: signer.address });
  }
}
