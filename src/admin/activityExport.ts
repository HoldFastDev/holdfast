/**
 * Activity export for audits: every decision with its reasons, as CSV (for a spreadsheet) or JSON.
 *
 * Titles and reasons can carry text the agent chose (a token name, a memo), and a spreadsheet runs
 * a cell starting with =, +, -, @ or a control character as a formula. Such cells are prefixed with
 * an apostrophe, the usual guard, so opening the export can't run anything.
 */
import type { AuditEvent } from '../store/auditLog.js';

export const EXPORT_COLUMNS = ['time', 'agent', 'type', 'verdict', 'method', 'title', 'reason', 'usd', 'tx_hash', 'approval_id', 'target'] as const;

export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return '';
  let s = String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function toCsv(events: readonly AuditEvent[]): string {
  const rows = events.map((e) =>
    [new Date(e.at).toISOString(), e.agentId, e.type, e.verdict, e.method, e.title, e.reason, e.txUsd, e.txHash, e.approvalId, e.target].map(csvCell).join(','),
  );
  return `${[EXPORT_COLUMNS.join(','), ...rows].join('\r\n')}\r\n`;
}
