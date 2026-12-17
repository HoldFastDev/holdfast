// Holdfast owner dashboard. No framework, no build step, no third-party code.
// Security: every piece of data is rendered with textContent (agent-controlled strings such as
// token symbols or EIP-712 names can never become markup), the admin token lives only in
// sessionStorage, and the page runs under a strict Content-Security-Policy.
'use strict';

(() => {
  const TOKEN_KEY = 'holdfast.adminToken';
  const FILTERS = [
    ['all', 'All'],
    ['blocked', 'Blocked'],
    ['held', 'Held'],
    ['allowed', 'Allowed'],
    ['owner', 'Owner'],
  ];

  const state = {
    token: sessionStorage.getItem(TOKEN_KEY),
    overview: null,
    pending: [],
    events: [],
    filter: 'all',
    expanded: new Set(),
    hasMore: true,
    loadingMore: false,
    streamCtrl: null,
    backoff: 1000,
    refreshTimer: null,
    fresh: new Set(),
    role: 'owner',
    canEditRules: false,
    rules: null,
    tasks: {},
  };
  // The "give a task" form for each agent survives re-renders, so a refresh never wipes what the
  // owner is typing.
  const taskForms = new Map();

  // ───────────────────────── DOM helpers ─────────────────────────
  function h(tag, props, ...children) {
    const el = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'class') el.className = v;
        // CSSOM, not a style attribute: allowed under the strict CSP (style-src 'self').
        else if (k === 'style') el.style.cssText = v;
        else if (k === 'text') el.textContent = String(v);
        else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : String(v));
      }
    }
    append(el, children);
    return el;
  }
  function append(el, children) {
    for (const c of children.flat()) {
      if (c === null || c === undefined || c === false) continue;
      el.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return el;
  }
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const ICONS = {
    check: ['M5 12.5l4.5 4.5L19 7.5'],
    download: ['M12 4v11', 'M7 10.5l5 5 5-5', 'M5 20h14'],
    x: ['M6 6l12 12', 'M18 6L6 18'],
    snow: ['M12 2v20', 'M4.9 7l14.2 10', 'M19.1 7L4.9 17', 'M9 4l3 3 3-3', 'M9 20l3-3 3 3'],
    play: ['M8 5.5v13l11-6.5z'],
    copy: ['M9 9h10v10H9z', 'M5 15V5h10'],
    logout: ['M15 4h4v16h-4', 'M10 8l-4 4 4 4', 'M6 12h10'],
    refresh: ['M20 11a8 8 0 1 0-2.3 5.7', 'M20 4v7h-7'],
    key: ['M7 15.5a3.5 3.5 0 1 1 0-7 3.5 3.5 0 0 1 0 7z', 'M10.5 12H21', 'M18 12v3', 'M21 12v2'],
  };
  function icon(name) {
    const s = document.createElementNS(SVG_NS, 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('fill', 'none');
    s.setAttribute('stroke', 'currentColor');
    s.setAttribute('stroke-width', '2');
    s.setAttribute('stroke-linecap', 'round');
    s.setAttribute('stroke-linejoin', 'round');
    s.setAttribute('aria-hidden', 'true');
    for (const d of ICONS[name]) {
      const p = document.createElementNS(SVG_NS, 'path');
      p.setAttribute('d', d);
      s.append(p);
    }
    return s;
  }
  function logo() {
    const s = document.createElementNS(SVG_NS, 'svg');
    s.setAttribute('viewBox', '0 0 32 32');
    s.setAttribute('aria-hidden', 'true');
    const defs = document.createElementNS(SVG_NS, 'defs');
    const grad = document.createElementNS(SVG_NS, 'linearGradient');
    grad.id = 'afw-logo';
    grad.setAttribute('x1', '0');
    grad.setAttribute('y1', '0');
    grad.setAttribute('x2', '0');
    grad.setAttribute('y2', '1');
    for (const [offset, color] of [['0', '#6366f1'], ['1', '#2dd4bf']]) {
      const stop = document.createElementNS(SVG_NS, 'stop');
      stop.setAttribute('offset', offset);
      stop.setAttribute('stop-color', color);
      grad.append(stop);
    }
    defs.append(grad);
    const shield = document.createElementNS(SVG_NS, 'path');
    shield.setAttribute('d', 'M16 1 29 6 28 18 16 31 4 18 3 6Z');
    shield.setAttribute('fill', 'url(#afw-logo)');
    const tick = document.createElementNS(SVG_NS, 'path');
    tick.setAttribute('d', 'm10 16 4 4 8-9');
    tick.setAttribute('stroke', 'white');
    tick.setAttribute('stroke-width', '3');
    tick.setAttribute('fill', 'none');
    tick.setAttribute('stroke-linecap', 'round');
    tick.setAttribute('stroke-linejoin', 'round');
    s.append(defs, shield, tick);
    return s;
  }

  // ───────────────────────── formatting ─────────────────────────
  const usd = (n) =>
    n === null || n === undefined
      ? '—'
      : `$${Number(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  const compactUsd = (n) =>
    n >= 1_000_000 ? `$${(n / 1_000_000).toFixed(2)}M` : n >= 10_000 ? `$${(n / 1000).toFixed(1)}k` : usd(n);
  const short = (a) => (typeof a === 'string' && a.length > 14 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a || '—');
  function ago(ms) {
    const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 5) return 'just now';
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return new Date(ms).toLocaleDateString();
  }
  function countdown(expiresAt) {
    const s = Math.max(0, Math.round((expiresAt - Date.now()) / 1000));
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')} left`;
  }

  function timeLeft(at) {
    const s = Math.max(0, Math.round((at - Date.now()) / 1000));
    if (s === 0) return 'ended';
    if (s < 3600) return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s left`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m left`;
    return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h left`;
  }

  function verdictPill(ev) {
    const outcome = ev.detail && typeof ev.detail === 'object' ? ev.detail.outcome : undefined;
    if (ev.type === 'freeze') return h('span', { class: 'pill red', text: 'Frozen' });
    if (ev.type === 'unfreeze') return h('span', { class: 'pill blue', text: 'Unfrozen' });
    if (ev.type === 'policy') return h('span', { class: 'pill blue', text: 'Rules' });
    if (ev.type === 'refused') return h('span', { class: 'pill red', text: ev.verdict === 'BLOCK_CRITICAL' ? 'Frozen' : 'Refused' });
    if (ev.type === 'approval') {
      if (outcome === 'broadcast') return h('span', { class: 'pill green', text: 'Approved' });
      if (outcome === 'rejected') return h('span', { class: 'pill red', text: 'Rejected' });
      if (outcome === 'expired') return h('span', { class: 'pill gray', text: 'Expired' });
      if (outcome === 'cancelled') return h('span', { class: 'pill gray', text: 'Cancelled' });
      return h('span', { class: 'pill red', text: 'Failed' });
    }
    switch (ev.verdict) {
      case 'ALLOW':
        return h('span', { class: 'pill green', text: 'Allowed' });
      case 'REQUIRE_HUMAN_APPROVAL':
        return h('span', { class: 'pill amber', text: 'Held' });
      case 'BLOCK_CRITICAL':
        return h('span', { class: 'pill red', text: 'Critical' });
      default:
        return h('span', { class: 'pill red', text: 'Blocked' });
    }
  }

  function matchesFilter(ev, filter) {
    switch (filter) {
      case 'allowed':
        return ev.verdict === 'ALLOW';
      case 'blocked':
        return ev.verdict === 'REJECT' || ev.verdict === 'BLOCK_CRITICAL';
      case 'held':
        return ev.verdict === 'REQUIRE_HUMAN_APPROVAL';
      case 'owner':
        return ev.type === 'approval' || ev.type === 'freeze' || ev.type === 'unfreeze' || ev.type === 'policy';
      default:
        return true;
    }
  }

  function copyButton(value) {
    return h(
      'button',
      {
        class: 'copy',
        title: 'Copy',
        'aria-label': 'Copy',
        onclick: (e) => {
          e.stopPropagation();
          navigator.clipboard?.writeText(value).then(() => toast('Copied', 'ok'));
        },
      },
      icon('copy'),
    );
  }

  /** Two-step button: first click arms it, a second click within 4s confirms. */
  function confirmButton(label, armedLabel, variant, iconName, onConfirm) {
    let armed = false;
    let timer = null;
    const text = h('span', { text: label });
    const btn = h('button', { class: `btn ${variant}`, type: 'button' }, icon(iconName), text);
    btn.addEventListener('click', async () => {
      if (!armed) {
        armed = true;
        btn.classList.add('armed');
        text.textContent = armedLabel;
        timer = setTimeout(() => {
          armed = false;
          btn.classList.remove('armed');
          text.textContent = label;
        }, 4000);
        return;
      }
      clearTimeout(timer);
      btn.disabled = true;
      text.textContent = 'Working…';
      try {
        await onConfirm();
      } finally {
        btn.disabled = false;
        armed = false;
        btn.classList.remove('armed');
        text.textContent = label;
      }
    });
    return btn;
  }

  function toast(message, kind) {
    const t = h('div', { class: `toast ${kind || ''}`, text: message });
    document.getElementById('toasts').append(t);
    setTimeout(() => t.remove(), 4500);
  }

  // ───────────────────────── API ─────────────────────────
  class Unauthorized extends Error {}
  async function api(path, options = {}) {
    const res = await fetch(`/admin/api${path}`, {
      ...options,
      headers: { authorization: `Bearer ${state.token}`, ...(options.body ? { 'content-type': 'application/json' } : {}) },
      cache: 'no-store',
    });
    if (res.status === 401) throw new Unauthorized();
    const body = await res.json().catch(() => ({}));
    if (!res.ok && res.status !== 409) throw new Error(body.message || body.error || `HTTP ${res.status}`);
    return body;
  }

  /** The last 90 days of activity as a CSV file (the API needs the token, so not a plain link). */
  async function downloadActivity() {
    try {
      const res = await fetch('/admin/api/export?format=csv&days=90', { headers: { authorization: `Bearer ${state.token}` }, cache: 'no-store' });
      if (res.status === 401) throw new Unauthorized();
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') || '')?.[1] || 'holdfast-activity.csv';
      const url = URL.createObjectURL(await res.blob());
      const a = h('a', { href: url, download: name });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      const cut = res.headers.get('x-holdfast-truncated');
      toast(cut ? `Downloaded the most recent ${Number(cut).toLocaleString()} events.` : `Downloaded ${name}.`, 'ok');
    } catch (err) {
      if (err instanceof Unauthorized) return logout();
      toast(`Export failed: ${err.message}`, 'bad');
    }
  }

  // ───────────────────────── login ─────────────────────────
  function renderLogin(error) {
    stopStream();
    const app = document.getElementById('app');
    const input = h('input', {
      class: 'field',
      type: 'password',
      autocomplete: 'current-password',
      placeholder: 'Admin token',
      'aria-label': 'Admin token',
      spellcheck: 'false',
    });
    const err = h('div', { class: 'error', text: error || '' });
    const submit = async () => {
      const token = input.value.trim();
      if (!token) return;
      state.token = token;
      try {
        await api('/overview');
        sessionStorage.setItem(TOKEN_KEY, token);
        start();
      } catch (e) {
        state.token = null;
        err.textContent = e instanceof Unauthorized ? 'That token is not valid.' : e.message;
      }
    };
    input.addEventListener('keydown', (e) => e.key === 'Enter' && submit());
    app.replaceChildren(
      h(
        'div',
        { class: 'login' },
        h(
          'div',
          { class: 'login-card' },
          h('div', { class: 'brand' }, logo(), 'Holdfast'),
          h('p', { text: 'Owner dashboard' }),
          input,
          h('button', { class: 'btn primary', type: 'button', onclick: submit, text: 'Sign in' }),
          err,
          h('div', { class: 'hint', text: 'Use the token printed when you set up Holdfast.' }),
        ),
      ),
    );
    input.focus();
  }

  function logout() {
    sessionStorage.removeItem(TOKEN_KEY);
    state.token = null;
    renderLogin();
  }

  /** "Frozen 2m ago from the dashboard. All requests are refused." */
  function freezeNote(f) {
    const by = String(f.frozenBy || '');
    const where = by.startsWith('dashboard') ? 'from the dashboard' : by.startsWith('telegram') ? 'from Telegram' : by ? `by ${by}` : '';
    const reason = String(f.reason || '');
    const why = /^owner rejected approval/.test(reason) ? 'after you rejected a request' : reason && reason !== 'frozen from the dashboard' ? `(${reason})` : '';
    return `Frozen ${ago(Date.parse(f.frozenAt))}${where ? ` ${where}` : ''}${why ? ` ${why}` : ''}. All requests are refused.`;
  }

  // ───────────────────────── shell ─────────────────────────
  const els = {};
  function renderShell() {
    els.live = h('span', { class: 'live' }, h('span', { class: 'dot' }), h('span', { text: 'Connecting' }));
    els.kpis = h('section', { class: 'kpis', 'aria-label': 'Last 24 hours' });
    els.tabs = h('div', { class: 'tabs', role: 'tablist' });
    els.feed = h('ul', { class: 'feed' });
    els.more = h('div', { class: 'more' });
    els.approvals = h('div', { class: 'panel-body' });
    els.approvalCount = h('span', { class: 'count hidden' });
    els.agents = h('div', { class: 'panel-body' });
    els.version = h('span', { class: 'dim mono' });
    els.rules = h('div', { class: 'panel-body rules' });
    els.rulesFile = h('span', { class: 'dim mono' });

    for (const [key, label] of FILTERS) {
      els.tabs.append(
        h('button', {
          class: 'tab',
          role: 'tab',
          'aria-selected': String(state.filter === key),
          'data-filter': key,
          text: label,
          onclick: () => setFilter(key),
        }),
      );
    }

    document.getElementById('app').replaceChildren(
      h(
        'div',
        { class: 'shell' },
        h(
          'header',
          { class: 'topbar' },
          h('div', { class: 'brand' }, logo(), 'Holdfast'),
          els.live,
          h('div', { class: 'spacer' }),
          els.version,
          h('button', { class: 'btn ghost', type: 'button', onclick: logout, title: 'Sign out' }, icon('logout'), 'Sign out'),
        ),
        els.kpis,
        h(
          'div',
          { class: 'grid' },
          h(
            'section',
            { class: 'panel', 'aria-label': 'Activity' },
            h('div', { class: 'panel-head' }, h('h2', { text: 'Activity' }), h('div', { class: 'spacer' }), els.tabs, h('button', { class: 'btn ghost export', type: 'button', onclick: downloadActivity, title: 'Download the last 90 days as CSV, for audits' }, icon('download'), 'Export')),
            els.feed,
            els.more,
          ),
          h(
            'div',
            null,
            h(
              'section',
              { class: 'panel', 'aria-label': 'Waiting for you' },
              h('div', { class: 'panel-head' }, h('h2', { text: 'Waiting for you' }), els.approvalCount),
              els.approvals,
            ),
            h(
              'section',
              { class: 'panel', 'aria-label': 'Agents' },
              h('div', { class: 'panel-head' }, h('h2', { text: 'Agents' })),
              els.agents,
            ),
          ),
        ),
        h(
          'section',
          { class: 'panel rules-panel', 'aria-label': 'Rules' },
          h('div', { class: 'panel-head' }, h('h2', { text: 'Rules' }), h('div', { class: 'spacer' }), els.rulesFile),
          els.rules,
        ),
      ),
    );
    renderRules();
  }

  // ───────────────────────── rules (policy editor) ─────────────────────────
  function renderRules() {
    if (!state.canEditRules) {
      els.rules.replaceChildren(
        h('div', { class: 'empty', text: state.role === 'viewer' ? 'Read-only access: only the owner can change the rules.' : 'Rule editing is not available on this server.' }),
      );
      return;
    }
    if (!state.rules) {
      els.rules.replaceChildren(
        h(
          'div',
          { class: 'rules-intro' },
          h('p', { text: 'Limits, allowed addresses, tokens and prices for every agent. Changes apply to the very next request and are recorded in the activity log. Adding agents or changing keys needs a restart.' }),
          h('button', { class: 'btn', type: 'button', onclick: openRules }, icon('key'), 'Edit rules'),
        ),
      );
      return;
    }
    const area = h('textarea', { class: 'rules-editor mono', spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Policy file (JSON)' });
    area.value = state.rules.document;
    const status = h('div', { class: 'rules-status', role: 'status' });
    const setStatus = (text, kind) => {
      status.textContent = text;
      status.className = `rules-status ${kind || ''}`;
    };
    area.addEventListener('input', () => {
      try {
        JSON.parse(area.value);
        setStatus('Valid JSON. Save to check it against the policy rules and apply it.', '');
      } catch (e) {
        setStatus(`Not valid JSON yet: ${e.message}`, 'err');
      }
    });
    const save = async () => {
      try {
        JSON.parse(area.value);
      } catch (e) {
        return setStatus(`Not valid JSON: ${e.message}`, 'err');
      }
      setStatus('Checking…', '');
      try {
        const res = await api('/policies', { method: 'POST', body: JSON.stringify({ document: area.value, version: state.rules.version }) });
        if (res.error) return setStatus(res.error, 'err');
        state.rules = { document: area.value, version: res.version };
        toast(res.changed.length > 0 ? `Rules updated for ${res.changed.join(', ')}. Live now.` : 'No changes to save.', 'ok');
        await refresh();
        renderRules();
      } catch (e) {
        if (e instanceof Unauthorized) return logout();
        setStatus(e.message, 'err');
      }
    };
    els.rules.replaceChildren(
      area,
      h(
        'div',
        { class: 'rules-actions' },
        status,
        h('div', { class: 'spacer' }),
        h('button', { class: 'btn ghost', type: 'button', onclick: () => ((state.rules = null), renderRules()) }, 'Close'),
        h('button', { class: 'btn green', type: 'button', onclick: save }, icon('play'), 'Save & apply'),
      ),
    );
    area.focus();
    area.setSelectionRange(0, 0);
    area.scrollTop = 0;
  }

  async function openRules() {
    try {
      state.rules = await api('/policies');
      if (state.rules.file) els.rulesFile.textContent = state.rules.file;
      renderRules();
    } catch (e) {
      handleError(e);
    }
  }

  function setLive(on, label) {
    if (!els.live) return;
    els.live.classList.toggle('on', on);
    els.live.lastChild.textContent = label;
  }

  // ───────────────────────── KPIs ─────────────────────────
  function renderKpis() {
    const o = state.overview;
    if (!o) return;
    const t = o.totals24h;
    const frozen = o.agents.filter((a) => a.frozen).length;
    const kpi = (label, value, sub, tone) =>
      h('div', { class: `kpi${tone ? ` ${tone}` : ''}` }, h('div', { class: 'label', text: label }), h('div', { class: 'value', text: value }), h('div', { class: 'sub', text: sub }));
    els.kpis.replaceChildren(
      kpi('Blocked in 24 hours', String(t.blocked + t.refused), t.blockedUsd > 0 ? `${compactUsd(t.blockedUsd)} stopped` : 'attacks and rule violations', t.blocked + t.refused > 0 ? 'bad' : ''),
      kpi('Waiting for you', String(o.pendingCount), `${t.held} held in 24 hours`, o.pendingCount > 0 ? 'warn' : ''),
      kpi('Allowed or approved in 24 hours', String(t.allowed + t.approved), `${compactUsd(t.allowedUsd)}${t.approved > 0 ? `, ${t.approved} approved by you` : ''}`, ''),
      kpi('Agents', String(o.agents.length), frozen > 0 ? `${frozen} frozen` : 'all active', frozen > 0 ? 'alert-sub' : ''),
    );
    els.version.textContent = `v${o.version}`;
  }

  // ───────────────────────── approvals ─────────────────────────
  function renderApprovals() {
    const list = state.pending;
    els.approvalCount.textContent = String(list.length);
    els.approvalCount.classList.toggle('hidden', list.length === 0);
    if (list.length === 0) {
      els.approvals.replaceChildren(h('div', { class: 'empty', text: 'Nothing needs your approval.' }));
      return;
    }
    els.approvals.replaceChildren(
      ...list.map((a) => {
        const changes = (a.simulationSummary || []).slice(0, 6).map((c) =>
          h(
            'li',
            null,
            h('span', { class: String(c.delta).startsWith('-') ? 'neg' : 'pos', text: `${c.delta} ${c.asset}` }),
            c.usdValue !== null && c.usdValue !== undefined ? h('span', { class: 'muted', text: `(${usd(Math.abs(c.usdValue))})` }) : null,
            h('span', { class: 'dim', text: String(c.delta).startsWith('-') ? '→' : '←' }),
            h('span', { class: 'mono dim', text: short(c.counterparty) }),
          ),
        );
        const cd = h('span', { class: 'countdown', 'data-expires': String(a.expiresAt), text: countdown(a.expiresAt) });
        return h(
          'div',
          { class: 'approval' },
          h('div', { class: 'approval-head' }, h('span', { class: 'title', text: a.agentId }), h('span', { class: 'spacer' }), cd),
          (a.summary || []).length ? h('ul', { class: 'does' }, a.summary.map((line) => h('li', { text: line }))) : null,
          h('div', { class: 'reason', text: a.reason }),
          h(
            'dl',
            { class: 'kv' },
            a.taskNote ? h('dt', { text: 'Task' }) : null,
            a.taskNote ? h('dd', { text: a.taskNote }) : null,
            h('dt', { text: 'Action' }),
            h('dd', { text: `${a.kind === 'typedData' ? 'Sign typed data' : 'Send transaction'}${a.calls.length ? ` (${a.calls.join(', then ')})` : ''}` }),
            h('dt', { text: a.calls.length ? 'Contract' : 'To' }),
            h('dd', { class: 'mono' }, short(a.target), a.target ? copyButton(a.target) : null),
            h('dt', { text: 'Value' }),
            h('dd', { text: usd(a.txUsd) }),
            h('dt', { text: 'Signing' }),
            h('dd', { text: a.signing === 'firewall' ? 'Held by Holdfast, signed only if you approve' : "Agent's own signature" }),
          ),
          changes.length ? h('div', null, h('div', { class: 'dim', text: 'Simulated changes' }), h('ul', { class: 'changes' }, changes)) : null,
          state.role === 'owner'
            ? h(
                'div',
                { class: 'approval-actions' },
                confirmButton('Approve & send', 'Confirm approve', 'green', 'play', () => decide(a.approvalId, 'approve')),
                confirmButton('Reject & freeze', 'Confirm reject', 'red', 'x', () => decide(a.approvalId, 'reject')),
              )
            : h('div', { class: 'dim', text: 'Read-only access: the owner decides.' }),
        );
      }),
    );
  }

  async function decide(approvalId, action) {
    try {
      const res = await api(`/approvals/${encodeURIComponent(approvalId)}/${action}`, { method: 'POST' });
      if (res.ok) toast(action === 'approve' ? (res.result ? `Approved and sent: ${short(String(res.result))}` : 'Approved and sent.') : 'Rejected. The agent is frozen.', 'ok');
      else toast(res.message || 'Not done', 'bad');
    } catch (e) {
      handleError(e);
    }
    await refresh();
  }

  // ───────────────────────── agents ─────────────────────────
  function renderAgents() {
    const o = state.overview;
    if (!o) return;
    if (o.agents.length === 0) {
      els.agents.replaceChildren(h('div', { class: 'empty', text: 'No agents in the policy file.' }));
      return;
    }
    els.agents.replaceChildren(
      ...o.agents.map((a) => {
        const pct = a.dailyLimitUsd > 0 ? Math.min(100, (a.spentTodayUsd / a.dailyLimitUsd) * 100) : 0;
        const bar = h('div', { class: `bar ${pct >= 80 ? 'warn' : ''}` }, h('span', { style: `width:${pct.toFixed(1)}%` }));
        const action = state.role !== 'owner'
          ? null
          : a.frozen
          ? confirmButton('Unfreeze', 'Confirm unfreeze', 'green', 'play', () => agentAction(a.agentId, 'unfreeze'))
          : confirmButton('Freeze', 'Confirm freeze', 'red', 'snow', () => agentAction(a.agentId, 'freeze'));
        return h(
          'div',
          { class: 'agent' },
          h(
            'div',
            { class: 'agent-top' },
            h('span', { class: 'agent-name', text: a.agentId }),
            a.frozen ? h('span', { class: 'pill red', text: 'Frozen' }) : h('span', { class: 'pill green', text: 'Active' }),
            a.pending > 0 ? h('span', { class: 'pill amber', text: `${a.pending} waiting` }) : null,
            h('span', { class: 'spacer' }),
            action,
          ),
          h(
            'div',
            { class: 'agent-sub' },
            h('span', { class: 'mono' }, short(a.address), copyButton(a.address)),
            a.managedKey ? h('span', { class: 'keytag' }, icon('key'), 'Key held by Holdfast') : h('span', { text: 'Agent-held key' }),
            h('span', { text: `Chain ${a.chainId}` }),
            h('span', { text: `Last 24 hours: ${a.stats24h.blocked + a.stats24h.refused} blocked, ${a.stats24h.allowed + a.stats24h.approved} allowed or approved` }),
          ),
          a.frozen ? h('div', { class: 'frozen-note', text: freezeNote(a.frozen) }) : null,
          h('div', { class: 'spend' }, h('span', { text: `Spent today ${usd(a.spentTodayUsd)}` }), h('span', { text: `Daily limit ${usd(a.dailyLimitUsd)}` })),
          bar,
          renderTasks(a.agentId),
        );
      }),
    );
  }

  async function agentAction(agentId, action) {
    try {
      await api(`/agents/${encodeURIComponent(agentId)}/${action}`, { method: 'POST', body: action === 'freeze' ? JSON.stringify({ reason: 'frozen from the dashboard' }) : undefined });
      toast(action === 'freeze' ? `${agentId} is frozen. Every request is refused.` : `${agentId} is active again.`, 'ok');
    } catch (e) {
      handleError(e);
    }
    await refresh();
  }

  // ───────────────────────── tasks ─────────────────────────
  const MODE_NOTE = {
    required: 'Every transaction must fit one of these tasks.',
    optional: 'Transactions that fit a task skip the soft-limit hold.',
  };

  function renderTasks(agentId) {
    const t = state.tasks[agentId];
    if (!t || !t.mode || t.mode === 'off') return null;
    const active = t.mandates.filter((m) => m.status === 'active');
    const rows = active.map((m) =>
      h(
        'li',
        { class: 'task' },
        h(
          'div',
          { class: 'task-top' },
          h('span', { class: 'task-name', text: m.task }),
          h('span', { class: 'spacer' }),
          state.role === 'owner' ? confirmButton('Revoke', 'Confirm revoke', 'red', 'x', () => revokeTask(agentId, m.id)) : null,
        ),
        h(
          'div',
          { class: 'task-sub' },
          h('span', { text: `${m.uses - m.used} of ${m.uses} use${m.uses === 1 ? '' : 's'} left` }),
          ...(m.remaining || []).filter(Boolean).map((r) => h('span', { text: r })),
          m.maxUsd !== null ? h('span', { text: `${usd(m.maxUsd - m.spentUsd)} of ${usd(m.maxUsd)} budget left` }) : null,
          h('span', { 'data-until': String(Date.parse(m.expiresAt)), text: timeLeft(Date.parse(m.expiresAt)) }),
        ),
      ),
    );
    return h(
      'div',
      { class: 'tasks' },
      h('div', { class: 'tasks-head' }, h('span', { class: 'tasks-title', text: 'Tasks' }), h('span', { class: 'dim', text: MODE_NOTE[t.mode] || '' })),
      rows.length ? h('ul', { class: 'task-list' }, rows) : h('div', { class: 'dim', text: t.mode === 'required' ? 'No active tasks, so every transaction is refused.' : 'No active tasks.' }),
      state.role === 'owner' ? taskForm(agentId) : null,
    );
  }

  /** The owner's form for a new task: a payment or a swap. Other kinds go through the admin API. */
  function taskForm(agentId) {
    const existing = taskForms.get(agentId);
    if (existing) return existing;
    const input = (name, placeholder, extra = {}) => h('input', { class: 'field', name, placeholder, autocomplete: 'off', spellcheck: 'false', ...extra });
    const select = (name, options) => h('select', { class: 'field', name }, ...options.map(([value, text]) => h('option', { value, text })));
    const labelled = (caption, control) => h('label', { class: 'task-field' }, h('span', { text: caption }), control);
    const f = {
      task: input('task', 'e.g. Pay invoice 1042', { class: 'field sans' }),
      kind: select('kind', [
        ['pay', 'Pay'],
        ['swap', 'Swap'],
      ]),
      to: input('to', '0x…'),
      token: input('token', 'USDC or ETH'),
      max: input('max', '50', { inputmode: 'decimal' }),
      sell: input('sell', 'WETH'),
      buy: input('buy', 'USDC'),
      maxSell: input('maxSell', '0.05', { inputmode: 'decimal' }),
      uses: input('uses', '1', { type: 'number', min: '1', max: '1000', value: '1' }),
      ends: select('ends', [
        ['30m', '30 minutes'],
        ['2h', '2 hours'],
        ['1d', '1 day'],
      ]),
    };
    f.ends.value = '2h';
    const payRow = h('div', { class: 'task-row' }, labelled('Pay to', f.to), labelled('Token', f.token), labelled('Up to', f.max));
    const swapRow = h('div', { class: 'task-row hidden' }, labelled('Sell', f.sell), labelled('For', f.buy), labelled('Sell up to', f.maxSell));
    f.kind.addEventListener('change', () => {
      payRow.classList.toggle('hidden', f.kind.value !== 'pay');
      swapRow.classList.toggle('hidden', f.kind.value !== 'swap');
    });
    const status = h('div', { class: 'rules-status', role: 'status' });
    const body = h(
      'div',
      { class: 'task-form hidden' },
      labelled('What is it for?', f.task),
      h('div', { class: 'task-row' }, labelled('Kind', f.kind), labelled('Times', f.uses), labelled('Ends in', f.ends)),
      payRow,
      swapRow,
      h(
        'div',
        { class: 'rules-actions' },
        status,
        h('div', { class: 'spacer' }),
        h('button', { class: 'btn ghost', type: 'button', onclick: () => close() }, 'Cancel'),
        h('button', { class: 'btn green', type: 'button', onclick: () => submit() }, icon('play'), 'Give task'),
      ),
    );
    const open = h('button', { class: 'btn ghost task-open', type: 'button', onclick: () => (body.classList.remove('hidden'), open.classList.add('hidden'), f.task.focus()) }, '+ Give a task');
    const wrap = h('div', null, open, body);
    const close = () => {
      body.classList.add('hidden');
      open.classList.remove('hidden');
      status.textContent = '';
    };
    const submit = async () => {
      const allow =
        f.kind.value === 'pay'
          ? [{ pay: { to: f.to.value.trim(), token: f.token.value.trim(), max: f.max.value.trim() } }]
          : [{ swap: { sell: f.sell.value.trim(), buy: f.buy.value.trim(), maxSell: f.maxSell.value.trim() } }];
      const payload = { task: f.task.value.trim(), allow, uses: Number(f.uses.value) || 1, expiresIn: f.ends.value };
      status.className = 'rules-status';
      status.textContent = 'Checking…';
      try {
        const res = await fetch(`/admin/api/agents/${encodeURIComponent(agentId)}/mandates`, {
          method: 'POST',
          headers: { authorization: `Bearer ${state.token}`, 'content-type': 'application/json' },
          body: JSON.stringify(payload),
        });
        if (res.status === 401) throw new Unauthorized();
        const out = await res.json().catch(() => ({}));
        if (!res.ok) {
          status.className = 'rules-status err';
          // The API names the field (allow[0].pay.token: …); the form already shows which one.
          status.textContent = String(out.error || `HTTP ${res.status}`).replace(/^[\w.[\]]+: /, '');
          return;
        }
        for (const el of [f.task, f.to, f.token, f.max, f.sell, f.buy, f.maxSell]) el.value = '';
        f.uses.value = '1';
        close();
        toast(`Task given to ${agentId}: ${out.task}`, 'ok');
        await refresh();
      } catch (e) {
        handleError(e);
      }
    };
    taskForms.set(agentId, wrap);
    return wrap;
  }

  async function revokeTask(agentId, id) {
    try {
      await api(`/agents/${encodeURIComponent(agentId)}/mandates/${encodeURIComponent(id)}/revoke`, { method: 'POST' });
      toast('Task revoked. It stops at the next request.', 'ok');
    } catch (e) {
      handleError(e);
    }
    await refresh();
  }

  async function loadTasks(agents) {
    const lists = await Promise.all(agents.map((a) => api(`/agents/${encodeURIComponent(a.agentId)}/mandates`).catch(() => null)));
    state.tasks = Object.fromEntries(agents.map((a, i) => [a.agentId, lists[i]]));
  }

  // ───────────────────────── activity feed ─────────────────────────
  function eventItem(ev) {
    const li = h('li', { class: `event${state.fresh.has(ev.id) ? ' new' : ''}`, 'data-id': String(ev.id) });
    const meta = [h('span', { class: 'ev-agent', text: ev.agentId })];
    if (ev.reason) meta.push(' · ', ev.reason);
    else if (ev.method) meta.push(' · ', ev.method);
    const row = h(
      'button',
      { class: 'event-row', type: 'button', 'aria-expanded': String(state.expanded.has(ev.id)) },
      verdictPill(ev),
      h('div', { style: 'min-width:0' }, h('div', { class: 'event-title', text: ev.title }), h('div', { class: 'event-meta' }, meta)),
      h('span', { class: 'event-time', 'data-at': String(ev.at), title: new Date(ev.at).toLocaleString(), text: ago(ev.at) }),
    );
    row.addEventListener('click', () => {
      if (state.expanded.has(ev.id)) state.expanded.delete(ev.id);
      else state.expanded.add(ev.id);
      li.replaceWith(eventItem(ev));
    });
    li.append(row);
    if (state.expanded.has(ev.id)) li.append(eventDetail(ev));
    return li;
  }

  function eventDetail(ev) {
    const d = ev.detail && typeof ev.detail === 'object' ? ev.detail : {};
    const kv = h('dl', { class: 'kv' });
    const add = (k, v, mono, copy) => {
      if (v === null || v === undefined || v === '') return;
      kv.append(h('dt', { text: k }), h('dd', { class: mono ? 'mono' : '' }, String(v), copy ? copyButton(String(v)) : null));
    };
    add('When', new Date(ev.at).toLocaleString());
    add('Agent', ev.agentId);
    add('Method', ev.method, true);
    add('Reason', ev.reason);
    if (d.inspectionOnly === true) {
      add('Review', 'Inspection only. No approval or signing action is available.');
      add('Exposure', 'Unverified. Any displayed amount may be partial.');
      add('Operation', d.operation, true, true);
    }
    add(d.inspectionOnly ? 'Known amount' : 'Value', ev.txUsd !== null ? usd(ev.txUsd) : null);
    add('Target', ev.target, true, true);
    add('From', d.from, true, true);
    add('Tx hash', ev.txHash, true, true);
    add('Approval', ev.approvalId, true, true);
    if (d.by) add('By', d.by);
    if (d.outcome && typeof d.outcome === 'object' && d.outcome.error) add('Node said', d.outcome.error);
    const parts = [kv];
    if (Array.isArray(d.findings) && d.findings.length) {
      parts.push(
        h(
          'ul',
          { class: 'findings' },
          d.findings.map((f) => h('li', null, verdictPillFor(f.verdict), ' ', h('span', { class: 'rule', text: f.rule }), f.message)),
        ),
      );
    }
    const payee = refusedPayee(ev, d);
    if (payee && state.canEditRules) {
      parts.push(
        h(
          'div',
          { class: 'allow-payee' },
          h(
            'div',
            { class: 'allow-text' },
            h('p', { text: `Not one of ${ev.agentId}'s payees. Allow it only if you know whose address this is, character by character: an attacker can make an agent try to pay them.` }),
            h('p', { class: 'mono', text: payee }),
          ),
          confirmButton('Allow this payee', 'Click again to allow', 'ghost', 'check', async () => {
            const res = await fetch(`/admin/api/agents/${encodeURIComponent(ev.agentId)}/recipients`, {
              method: 'POST',
              headers: { authorization: `Bearer ${state.token}`, 'content-type': 'application/json' },
              body: JSON.stringify({ address: payee }),
            });
            if (res.status === 401) return logout();
            const out = await res.json().catch(() => ({}));
            if (!res.ok) return toast(out.error || `HTTP ${res.status}`, 'bad');
            toast(out.added ? `${short(payee)} is now one of ${ev.agentId}'s payees.` : `${short(payee)} was already allowed.`, 'ok');
            if (state.rules) openRules();
          }),
        ),
      );
    }
    if (Array.isArray(d.simulationSummary) && d.simulationSummary.length) {
      parts.push(
        h(
          'ul',
          { class: 'changes' },
          d.simulationSummary.map((c) =>
            h('li', null, h('span', { class: String(c.delta).startsWith('-') ? 'neg' : 'pos', text: `${c.delta} ${c.asset}` }), h('span', { class: 'mono dim', text: short(c.counterparty) })),
          ),
        ),
      );
    }
    return h('div', { class: 'event-detail' }, parts);
  }

  /** The address a request was refused for paying, if that was the only problem with it. */
  function refusedPayee(ev, d) {
    if (ev.type !== 'decision' || ev.verdict !== 'REJECT' || !Array.isArray(d.findings)) return null;
    if (d.findings.some((f) => f.verdict === 'BLOCK_CRITICAL' || (f.verdict === 'REJECT' && f.rule !== 'recipient'))) return null;
    const found = d.findings.find((f) => f.rule === 'recipient' && /not in allowedRecipients/.test(f.message));
    const m = found && /(0x[0-9a-fA-F]{40})/.exec(found.message);
    return m ? m[1] : null;
  }

  function verdictPillFor(v) {
    const map = { ALLOW: ['green', 'ok'], REJECT: ['red', 'reject'], BLOCK_CRITICAL: ['red', 'critical'], REQUIRE_HUMAN_APPROVAL: ['amber', 'human'] };
    const [cls, label] = map[v] || ['gray', String(v).toLowerCase()];
    return h('span', { class: `pill ${cls}`, text: label });
  }

  function renderFeed() {
    if (state.events.length === 0) {
      els.feed.replaceChildren(h('li', { class: 'empty', text: state.filter === 'all' ? 'No activity yet. Point an agent at Holdfast to see decisions here.' : 'Nothing here yet.' }));
    } else {
      els.feed.replaceChildren(...state.events.map(eventItem));
    }
    els.more.replaceChildren(
      state.hasMore && state.events.length > 0
        ? h('button', { class: 'btn ghost', type: 'button', onclick: loadMore, text: state.loadingMore ? 'Loading…' : 'Load older' })
        : h('span'),
    );
  }

  async function loadEvents() {
    const res = await api(`/events?filter=${state.filter}&limit=50`);
    state.events = res.events;
    state.hasMore = res.events.length === 50;
    renderFeed();
  }

  async function loadMore() {
    if (state.loadingMore || state.events.length === 0) return;
    state.loadingMore = true;
    renderFeed();
    try {
      const oldest = state.events[state.events.length - 1].id;
      const res = await api(`/events?filter=${state.filter}&limit=50&before=${oldest}`);
      state.events.push(...res.events);
      state.hasMore = res.events.length === 50;
    } catch (e) {
      handleError(e);
    } finally {
      state.loadingMore = false;
      renderFeed();
    }
  }

  function setFilter(key) {
    state.filter = key;
    for (const t of els.tabs.children) t.setAttribute('aria-selected', String(t.dataset.filter === key));
    loadEvents().catch(handleError);
  }

  // ───────────────────────── live updates ─────────────────────────
  function onStreamMessage(msg) {
    if (msg.type !== 'event') return;
    const ev = msg.event;
    if (matchesFilter(ev, state.filter) && !state.events.some((e) => e.id === ev.id)) {
      state.fresh.add(ev.id);
      state.events.unshift(ev);
      if (state.events.length > 500) state.events.length = 500;
      if (els.feed.querySelector('.empty')) els.feed.replaceChildren();
      els.feed.prepend(eventItem(ev));
      setTimeout(() => state.fresh.delete(ev.id), 2000);
    }
    scheduleRefresh();
  }

  async function connectStream() {
    stopStream();
    const ctrl = new AbortController();
    state.streamCtrl = ctrl;
    try {
      const res = await fetch('/admin/api/stream', { headers: { authorization: `Bearer ${state.token}` }, signal: ctrl.signal, cache: 'no-store' });
      if (res.status === 401) return logout();
      if (!res.ok || !res.body) throw new Error(`stream ${res.status}`);
      setLive(true, 'Live');
      state.backoff = 1000;
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += value;
        let nl;
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl);
          buf = buf.slice(nl + 1);
          if (line) {
            try {
              onStreamMessage(JSON.parse(line));
            } catch {
              // ignore a malformed line
            }
          }
        }
      }
    } catch {
      if (ctrl.signal.aborted) return;
    }
    if (ctrl.signal.aborted || !state.token) return;
    setLive(false, 'Reconnecting');
    setTimeout(() => state.token && connectStream(), state.backoff);
    state.backoff = Math.min(state.backoff * 2, 15000);
  }

  function stopStream() {
    state.streamCtrl?.abort();
    state.streamCtrl = null;
  }

  function scheduleRefresh() {
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(() => refresh().catch(handleError), 250);
  }

  async function refresh() {
    const [overview, approvals, me] = await Promise.all([api('/overview'), api('/approvals'), api('/me')]);
    if (me.role !== state.role || me.canEditRules !== state.canEditRules) {
      state.role = me.role;
      state.canEditRules = me.canEditRules;
      renderRules();
    }
    state.overview = overview;
    state.pending = approvals.pending;
    await loadTasks(overview.agents);
    renderKpis();
    renderApprovals();
    renderAgents();
  }

  function handleError(e) {
    if (e instanceof Unauthorized) return logout();
    toast(e.message || 'Something went wrong', 'bad');
  }

  function tick() {
    for (const el of document.querySelectorAll('[data-expires]')) el.textContent = countdown(Number(el.dataset.expires));
    for (const el of document.querySelectorAll('[data-at]')) el.textContent = ago(Number(el.dataset.at));
    for (const el of document.querySelectorAll('[data-until]')) el.textContent = timeLeft(Number(el.dataset.until));
  }

  async function start() {
    renderShell();
    try {
      await Promise.all([refresh(), loadEvents()]);
    } catch (e) {
      return handleError(e);
    }
    connectStream();
  }

  // `holdfast try` opens /dashboard#token=…: the fragment never leaves the browser. Take it, keep it
  // for this tab only, and drop it from the address bar and history.
  const fromLink = /^#token=([A-Za-z0-9_-]{16,128})$/.exec(location.hash);
  if (fromLink) {
    state.token = fromLink[1];
    sessionStorage.setItem(TOKEN_KEY, state.token);
    history.replaceState(null, '', location.pathname + location.search);
  }

  setInterval(tick, 1000);
  setInterval(() => state.token && els.kpis && refresh().catch(() => undefined), 20000);
  if (state.token) start();
  else renderLogin();
})();
