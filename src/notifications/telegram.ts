import { Bot } from 'grammy';
import { getAddress, isAddress } from 'viem';
import type { PendingApproval } from '../engine/approvalQueue.js';
import type { ApprovalNotifier, ApprovalOutcome, ApprovalService } from '../engine/approvalService.js';
import { sanitizeLabel } from '../engine/simulationPolicy.js';
import type { SimulationSummaryEntry } from '../engine/types.js';
import { errorMessage, log } from '../logger.js';

// ───────────────────────────── MarkdownV2 card ─────────────────────────────

/** Escapes every character Telegram MarkdownV2 treats as markup. */
export const escapeMarkdown = (text: string): string => text.replace(/[_*[\]()~`>#+\-=|{}.!\\]/g, '\\$&');
/**
 * Every value on the card may be attacker-influenced (token symbols, typed-data names, error text).
 * Strip newlines/control/bidi characters first so nothing can fake extra card lines, then escape.
 */
const esc = (text: string): string => escapeMarkdown(sanitizeLabel(text, 700, false));
/** Inline code span; only ` and \ need escaping inside. */
const code = (text: string): string => `\`${sanitizeLabel(text, 200, false).replace(/[`\\]/g, '\\$&')}\``;
const checksum = (address: string): string => (isAddress(address, { strict: false }) ? getAddress(address) : address);

const MAX_SUMMARY_LINES = 15;

function usd(value: number): string {
  const amount = Math.abs(value).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  return `${value < 0 ? '-' : ''}$${amount}`;
}

function summaryLine(e: SimulationSummaryEntry): string {
  const value = e.usdValue === null ? '(unpriced)' : `(${e.usdValue > 0 ? '+' : ''}${usd(e.usdValue)})`;
  const direction = e.delta.startsWith('-') ? 'to' : 'from';
  return `• ${esc(`${e.delta} ${e.asset} ${value} ${direction}`)} ${code(e.counterparty)}`;
}

/** A sentence with its addresses as code spans, so they stay copyable and unbroken. */
function withAddresses(line: string): string {
  return line
    .split(/(0x[0-9a-fA-F]{40})/)
    .map((part, i) => (i % 2 === 1 ? code(part) : esc(part)))
    .join('');
}

/** The card the owner sees while a request is held: what it does first, the details after. */
export function formatApprovalCard(a: PendingApproval): string {
  const lines = ['⚠️ *Approval required*', '', `*Agent:* ${code(a.agentId)}`];
  const summary = (a.summary ?? []).slice(0, MAX_SUMMARY_LINES);
  if (summary.length > 0) lines.push(`*${esc('What it does:')}*`, ...summary.map((l) => `• ${withAddresses(l)}`));
  if (a.taskNote) lines.push(`*Task:* ${esc(a.taskNote)}`);
  lines.push(
    `*${esc("Why it's held:")}* ${esc(a.reason)}`,
    '',
    `*Chain ID:* ${esc(a.chainId === null ? 'unknown' : String(a.chainId))}`,
    `*Action:* ${esc(a.kind === 'typedData' ? 'Sign typed data' : 'Send transaction')}${a.calls.length > 0 ? ` ${code(a.calls.join(' → '))}` : ''}`,
    `*Target contract:* ${a.target ? code(checksum(a.target)) : esc('(none)')}`,
  );
  if (a.txUsd !== null) lines.push(`*${esc('Value out (incl. max gas):')}* ${esc(usd(a.txUsd))}`);
  if (a.calls.some((c) => c.startsWith('unknown:') || c.startsWith('universalRouter.'))) {
    lines.push(`⚠️ _${esc('Undecoded contract call: simulation is advisory, the contract can behave differently on-chain')}_`);
  }
  if (a.txHash) lines.push(`*Tx hash:* ${code(a.txHash)}`);
  if (a.signing === 'firewall') lines.push(`*Signing:* ${esc('held by Holdfast, signed only if you approve')}`);

  lines.push('', `*Simulated asset changes*${a.simulation ? esc(` (${a.simulation.provider})`) : ''}`);
  if (!a.simulation) lines.push(`_${esc(a.kind === 'typedData' ? 'Signatures are not simulated' : 'Simulation off')}_`);
  else if (a.simulation.status !== 'success') lines.push(`_${esc(`Simulation ${a.simulation.status}`)}_`);
  else if (a.simulationSummary.length === 0) lines.push(`_${esc('No balance changes for the agent wallet')}_`);
  else {
    lines.push(...a.simulationSummary.slice(0, MAX_SUMMARY_LINES).map(summaryLine));
    if (a.simulationSummary.length > MAX_SUMMARY_LINES) {
      lines.push(esc(`…and ${a.simulationSummary.length - MAX_SUMMARY_LINES} more`));
    }
  }

  const expires = new Date(a.expiresAt).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
  lines.push('', `_${esc(`Expires ${expires}`)}_`);
  return lines.join('\n');
}

/** Footer appended once the request is resolved (buttons are removed by the edit). */
export function formatResolution(a: PendingApproval): string {
  switch (a.status) {
    case 'broadcast':
      return a.kind === 'transaction'
        ? `✅ *Approved and broadcast*\n*Live tx:* ${code(String(a.result))}`
        : `✅ *Approved and signed*\n*Signature:* ${code(String(a.result))}`;
    case 'failed':
      if (a.journaled) return 'Execution unconfirmed\\. Check execution history before retrying\\.';
      return `⚠️ *Approved, but the upstream refused it:* ${esc(a.error ?? 'unknown error')}`;
    case 'rejected':
      return `🛑 *Rejected\\.* Agent ${code(a.agentId)} is now *FROZEN*\\.\nSend ${code(`/unfreeze ${a.agentId}`)} to restore it\\.`;
    case 'expired':
      return '⌛ *Expired*\\. Nothing was broadcast\\.';
    case 'cancelled':
      return `🚫 *Cancelled:* ${esc(a.error ?? 'cancelled')}`;
    default:
      return '';
  }
}

export interface InlineKeyboardMarkup {
  inline_keyboard: { text: string; callback_data: string }[][];
}

export function approvalKeyboard(approvalId: string): InlineKeyboardMarkup {
  return {
    inline_keyboard: [
      [
        { text: '✅ Approve & Broadcast', callback_data: `approve:${approvalId}` },
        { text: '🛑 Reject & Freeze Agent', callback_data: `reject:${approvalId}` },
      ],
    ],
  };
}

// ───────────────────────────── notifier ─────────────────────────────

/** The two Bot API calls the notifier needs; grammy in production, a fake in tests. */
export interface TelegramTransport {
  send(chatId: string, markdown: string, keyboard?: InlineKeyboardMarkup): Promise<{ messageId: number }>;
  edit(chatId: string, messageId: number, markdown: string): Promise<void>;
}

export class TelegramNotifier implements ApprovalNotifier {
  private readonly messages = new Map<string, { chatId: string; messageId: number }>();

  constructor(private readonly transport: TelegramTransport) {}

  async notifyPending(a: PendingApproval): Promise<boolean> {
    if (!a.ownerId) return false;
    const { messageId } = await this.transport.send(a.ownerId, formatApprovalCard(a), approvalKeyboard(a.approvalId));
    this.messages.set(a.approvalId, { chatId: a.ownerId, messageId });
    return true;
  }

  async notifyResolved(a: PendingApproval): Promise<void> {
    const ref = this.messages.get(a.approvalId);
    if (!ref) return;
    // Editing without reply_markup also removes the buttons.
    await this.transport.edit(ref.chatId, ref.messageId, `${formatApprovalCard(a)}\n\n${formatResolution(a)}`);
    this.messages.delete(a.approvalId);
  }
}

// ───────────────────────────── handlers ─────────────────────────────

export const CALLBACK_PATTERN = /^(approve|reject):([0-9a-f-]{36})$/;

export interface CallbackEvent {
  /** ctx.from?.id.toString() */
  actorId: string | undefined;
  data: string;
  answer(text: string, alert: boolean): Promise<void>;
}

export interface CommandEvent {
  actorId: string | undefined;
  args: string;
  reply(text: string): Promise<void>;
}

function toast(outcome: ApprovalOutcome): string {
  if (!outcome.ok) return outcome.message.slice(0, 190);
  switch (outcome.action) {
    case 'approved':
      return `✅ Broadcast: ${String(outcome.result)}`.slice(0, 190);
    case 'rejected':
      return `🛑 Rejected. Agent ${outcome.approval.agentId} is frozen.`;
    case 'unfrozen':
      return `Agent ${outcome.agentId} unfrozen`;
    case 'frozen':
      return `🛑 Agent ${outcome.agentId} frozen`;
  }
}

/** Transport-independent handlers, so authorization and idempotency are unit-testable. */
export function createTelegramHandlers(service: ApprovalService) {
  return {
    async onCallback(event: CallbackEvent): Promise<void> {
      const match = CALLBACK_PATTERN.exec(event.data);
      const action = match?.[1];
      const approvalId = match?.[2];
      if (!action || !approvalId) return event.answer('Unknown action', false);
      if (!service.exists(approvalId)) return event.answer('This approval no longer exists', true);

      // Every click is checked against the approval's owner; anyone else is ignored.
      const expectedOwnerId = service.expectedOwner(approvalId);
      if (!event.actorId || event.actorId !== expectedOwnerId) {
        log.warn('telegram.unauthorized_click', { approvalId, actorId: event.actorId ?? null });
        return event.answer('⛔ Not authorized', true);
      }

      const outcome = action === 'approve' ? await service.approve(approvalId, event.actorId) : await service.reject(approvalId, event.actorId);
      return event.answer(toast(outcome), !outcome.ok);
    },

    async onUnfreeze(event: CommandEvent): Promise<void> {
      const agentId = event.args.trim();
      if (!agentId) return event.reply('Usage: /unfreeze <agentId>');
      const outcome = await service.unfreeze(agentId, event.actorId);
      if (!outcome.ok) return event.reply(outcome.code === 'unauthorized' ? '⛔ Not authorized' : outcome.message);
      if (outcome.action !== 'unfrozen') return;
      return event.reply(
        outcome.wasFrozen ? `✅ Agent ${agentId} unfrozen. Its RPC calls are allowed again.` : `Agent ${agentId} was not frozen.`,
      );
    },
  };
}

// ───────────────────────────── grammy wiring ─────────────────────────────

export interface TelegramRuntime {
  bot: Bot;
  notifier: TelegramNotifier;
}

export function createTelegramBot(token: string): TelegramRuntime {
  const bot = new Bot(token);
  const transport: TelegramTransport = {
    async send(chatId, markdown, keyboard) {
      const message = await bot.api.sendMessage(chatId, markdown, {
        parse_mode: 'MarkdownV2',
        link_preview_options: { is_disabled: true },
        ...(keyboard ? { reply_markup: keyboard } : {}),
      });
      return { messageId: message.message_id };
    },
    async edit(chatId, messageId, markdown) {
      await bot.api.editMessageText(chatId, messageId, markdown, {
        parse_mode: 'MarkdownV2',
        link_preview_options: { is_disabled: true },
      });
    },
  };
  return { bot, notifier: new TelegramNotifier(transport) };
}

export function registerTelegramHandlers(bot: Bot, service: ApprovalService): void {
  const handlers = createTelegramHandlers(service);

  bot.callbackQuery(/^(approve|reject):/, (ctx) =>
    handlers.onCallback({
      actorId: ctx.from?.id.toString(),
      data: ctx.callbackQuery.data,
      answer: async (text, alert) => {
        await ctx.answerCallbackQuery({ text, show_alert: alert });
      },
    }),
  );

  bot.command('unfreeze', (ctx) =>
    handlers.onUnfreeze({
      actorId: ctx.from?.id.toString(),
      args: ctx.match,
      reply: async (text) => {
        await ctx.reply(text);
      },
    }),
  );

  bot.catch((err) => log.error('telegram.handler_error', { reason: errorMessage(err.error) }));
}

/** Long polling; runs until bot.stop(). Failures are logged, never crash the proxy. */
export function startTelegramPolling(bot: Bot): void {
  bot
    .start({
      drop_pending_updates: true,
      onStart: (info) => log.info('telegram.started', { username: info.username }),
    })
    .catch((err: unknown) => log.error('telegram.polling_failed', { reason: errorMessage(err) }));
}
