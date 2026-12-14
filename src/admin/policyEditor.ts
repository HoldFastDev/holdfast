/**
 * Editing the policy file from the dashboard, safely:
 *
 *  - The owner edits the real file (config/policies.json), not a copy, so what's on disk is always
 *    what's running.
 *  - A save is validated exactly like startup does, and refused if the file changed since the
 *    owner loaded it (no silent overwrite of someone else's edit).
 *  - Limits, allowlists, tokens and prices apply immediately, to the very next request.
 *  - Anything tied to keys or identity (adding/removing agents, agentAddress, signer) is refused
 *    with a clear message: those need a restart, where keys are loaded and verified.
 *  - The previous file is kept as policies.json.previous, and every save is on the audit trail.
 */
import { createHash } from 'node:crypto';
import { copyFileSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { getAddress, isAddress } from 'viem';
import { parsePolicyConfig, PolicyConfigError, type AgentPolicy, type PolicyConfig } from '../engine/config.js';
import { lookalikeOf, trustedAddresses, type ThreatIntel } from '../engine/threats.js';
import type { AuditLog } from '../store/auditLog.js';

export const MAX_POLICY_BYTES = 512 * 1024;

export type PolicyUpdateResult = { ok: true; version: string; changed: string[] } | { ok: false; status: 400 | 404 | 409 | 413; error: string };

export interface PolicyEditor {
  read(): { document: string; version: string; file: string };
  update(document: string, version: string, actor: string): PolicyUpdateResult;
  /**
   * Adds one address to an agent's allowedRecipients (the dashboard's "Allow this payee"). Refused
   * for known scam addresses and look-alikes of addresses the agent already trusts.
   */
  allowRecipient(agentId: string, address: string, actor: string): PolicyUpdateResult;
}

const versionOf = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

/** Fields that only a restart may change: they decide which key signs and for whom. */
function identity(p: AgentPolicy): string {
  return JSON.stringify([p.agentAddress.toLowerCase(), p.signer ?? null, p.chainId]);
}

/** A stable rendering of everything else, to report which agents actually changed. */
function rules(p: AgentPolicy): string {
  return JSON.stringify(p, (_k, v: unknown) => {
    if (v instanceof Set) return [...v].sort();
    if (v instanceof Map) return [...v.entries()].sort(([a], [b]) => String(a).localeCompare(String(b)));
    if (typeof v === 'bigint') return v.toString();
    return v;
  });
}

export function createPolicyEditor(opts: { path: string; live: PolicyConfig; audit: AuditLog | null; threats?: ThreatIntel }): PolicyEditor {
  const live = opts.live as Map<string, AgentPolicy>;
  const editor: PolicyEditor = {
    read() {
      const document = readFileSync(opts.path, 'utf8');
      return { document, version: versionOf(document), file: basename(opts.path) };
    },

    update(document, version, actor) {
      if (Buffer.byteLength(document, 'utf8') > MAX_POLICY_BYTES) return { ok: false, status: 413, error: 'policy file is too large' };
      const current = readFileSync(opts.path, 'utf8');
      if (versionOf(current) !== version) {
        return { ok: false, status: 409, error: 'the policy file changed since you opened it; reload and apply your edit again' };
      }

      let next: PolicyConfig;
      try {
        next = parsePolicyConfig(JSON.parse(document));
      } catch (err) {
        if (err instanceof SyntaxError) return { ok: false, status: 400, error: `not valid JSON: ${err.message}` };
        if (err instanceof PolicyConfigError) return { ok: false, status: 400, error: err.message };
        throw err;
      }

      const before = [...live.keys()].sort();
      const after = [...next.keys()].sort();
      if (JSON.stringify(before) !== JSON.stringify(after)) {
        return { ok: false, status: 400, error: 'adding or removing agents needs a restart (keys are loaded and checked at startup)' };
      }
      for (const [id, p] of next) {
        if (identity(p) !== identity(live.get(id)!)) {
          return { ok: false, status: 400, error: `agents.${id}: changing agentAddress, signer or chainId needs a restart` };
        }
      }

      const changed = after.filter((id) => rules(next.get(id)!) !== rules(live.get(id)!));
      if (changed.length === 0) return { ok: true, version, changed };

      // Write atomically, keeping the previous version next to it.
      const tmp = `${opts.path}.tmp`;
      writeFileSync(tmp, document, { mode: 0o600 });
      copyFileSync(opts.path, `${opts.path}.previous`);
      renameSync(tmp, opts.path);

      // Apply in place: every component holds this same Map, so the next request sees the new rules.
      for (const id of changed) live.set(id, next.get(id)!);

      for (const id of changed) {
        opts.audit?.record({ agentId: id, type: 'policy', title: 'Rules changed from the dashboard', reason: `by ${actor}` });
      }
      return { ok: true, version: versionOf(document), changed };
    },

    allowRecipient(agentId, address, actor) {
      const policy = live.get(agentId);
      if (!policy) return { ok: false, status: 404, error: 'unknown agent' };
      if (!isAddress(address, { strict: false })) return { ok: false, status: 400, error: 'not an address' };
      const key = address.toLowerCase();
      if (/^0x0{40}$/.test(key)) return { ok: false, status: 400, error: 'the zero address burns whatever is sent to it' };
      if (opts.threats?.denylist.has(key)) return { ok: false, status: 400, error: `${address} is a known scam address (${opts.threats.source}); it can't be allowed` };
      const imitated = lookalikeOf(key, trustedAddresses(policy));
      if (imitated) {
        return { ok: false, status: 400, error: `${address} looks like ${getAddress(imitated)}, which this agent already trusts, but is a different address: address poisoning` };
      }
      const { document, version } = editor.read();
      if (policy.allowedRecipients.has(key)) return { ok: true, version, changed: [] };
      let doc: { agents?: Record<string, Record<string, unknown>> };
      try {
        doc = JSON.parse(document);
      } catch {
        return { ok: false, status: 400, error: 'the policy file is not valid JSON; fix it in the rules editor first' };
      }
      const raw = doc.agents?.[agentId];
      if (!raw || typeof raw !== 'object') return { ok: false, status: 404, error: 'unknown agent' };
      const listed = Array.isArray(raw.allowedRecipients) ? raw.allowedRecipients : [];
      raw.allowedRecipients = [...listed, getAddress(address)];
      return editor.update(`${JSON.stringify(doc, null, 2)}\n`, version, actor);
    },
  };
  return editor;
}
