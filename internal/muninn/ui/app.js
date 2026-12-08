'use strict';

// Every string shown here comes from Muninn or from Drakkar's output on a
// sample, so it is only ever inserted as text, never as markup.
(function () {
  const SVGNS = 'http://www.w3.org/2000/svg';
  const NODE_W = 208;
  const NODE_H = 64;
  const NODE_PAD = 8;
  const GAP_X = 28;
  const GAP_Y = 88;
  const MARGIN = 32;

  const FONT_FAMILY = 'system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';
  const FONT_LABEL = '13px ' + FONT_FAMILY;
  const FONT_SUB = '11px ' + FONT_FAMILY;
  const FONT_TL = '12px ' + FONT_FAMILY;

  const KINDS = ['fact', 'inference', 'hypothesis', 'conclusion', 'retraction'];
  const LANES = ['observation', ...KINDS];
  const EDGE_TYPES = ['supports', 'derives', 'retracts'];
  const TABS = ['graph', 'timeline', 'triples', 'checks', 'legend'];
  const PORT_INSET = 14;

  // Timeline geometry in screen pixels: the time axis zooms, the text does not.
  const TL = { left: 132, right: 16, top: 56, axisH: 40, rowH: 22, lanePad: 6, r: 6, labelMax: 220 };
  const DAY_MS = 86400000;
  const TICK_STEPS = [100, 250, 500, 1e3, 2e3, 5e3, 1e4, 15e3, 3e4, 6e4, 12e4, 3e5, 6e5, 9e5, 18e5, 36e5, 72e5,
    108e5, 216e5, 432e5, DAY_MS, 2 * DAY_MS, 7 * DAY_MS, 14 * DAY_MS, 28 * DAY_MS];
  const TICK_MIN_PX = 96;
  const TL_MIN_RANGE_MS = 100;

  const SPEEDS = ['0.5', '1', '2', '4', '8'];
  const PACINGS = ['even', 'real'];
  const REPLAY_EVEN_MS = 900;
  const REPLAY_GAP_CAP_MS = 2500;
  const REPLAY_MIN_MS = 60;

  const POLL_MS = 2000;
  const POLL_MAX_MS = 30000;

  const SESSIONS_MIN = 200;
  const SESSIONS_MAX = 640;
  const SESSIONS_DEFAULT = 280;

  const HASH_RE = /\b[0-9a-f]{64}\b/gi;

  const state = {
    sessions: [],
    sessionsSig: null,
    sessionId: null,
    graph: null,
    claims: new Map(),
    observations: new Map(),
    details: new Map(),
    selected: null,
    known: { sessionId: null, ids: new Set() },
    fresh: new Set(),
    bounds: null,
    view: null,
    live: true,
    events: [],
    eventById: new Map(),
    retractedBy: new Map(),
    graphEls: { nodes: new Map(), edges: [] },
    tl: null,
    replay: null,
    replaySpeed: '1',
    replayPacing: 'even',
    // The check of the session on screen, or { error } when it failed.
    check: null,
    // Worst severity naming each node; the key of the selected violation and the ids it names.
    flags: new Map(),
    checkSel: null,
    checkHl: new Set(),
    // When the check on screen was computed; whether Run check is in flight.
    checkedAt: null,
    checking: false,
  };

  const $ = (id) => document.getElementById(id);
  const r1 = (n) => Math.round(n * 10) / 10;

  // ---- storage: a convenience, never required ----

  function load(key, fallback) {
    try {
      const v = window.localStorage.getItem('muninn.' + key);
      return v === null ? fallback : v;
    } catch (_) {
      return fallback;
    }
  }

  function save(key, value) {
    try { window.localStorage.setItem('muninn.' + key, String(value)); } catch (_) { /* unavailable */ }
  }

  // ---- DOM helpers ----

  function el(tag, attrs, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined) continue;
      if (k === 'class') e.className = v;
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v);
    }
    for (const c of children) {
      if (c === null || c === undefined) continue;
      e.append(c instanceof Node ? c : String(c));
    }
    return e;
  }

  function svgEl(tag, attrs) {
    const e = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v));
    return e;
  }

  function setStatus(msg, isError) {
    const s = $('status');
    s.textContent = msg || '';
    s.className = isError ? 'error' : '';
    s.title = msg || '';
  }

  async function getJSON(url) {
    const r = await fetch(url, { method: 'GET', headers: { Accept: 'application/json' }, cache: 'no-store' });
    let body = null;
    try { body = await r.json(); } catch (_) { body = null; }
    if (!r.ok) throw new Error((body && body.error) || (r.status + ' ' + r.statusText));
    return body;
  }

  function clock(d) {
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  }

  function localDate(iso) {
    const d = new Date(iso);
    if (!iso || Number.isNaN(d.getTime())) return String(iso || '');
    return d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
  }

  function dateEl(iso) {
    return el('span', { title: iso || '' }, localDate(iso));
  }

  // Text with every 64-hex hash set apart, still as text nodes.
  function rich(text) {
    const s = String(text === null || text === undefined ? '' : text);
    const frag = document.createDocumentFragment();
    let last = 0;
    for (const m of s.matchAll(HASH_RE)) {
      if (m.index > last) frag.append(s.slice(last, m.index));
      frag.append(el('span', { class: 'hash' }, m[0]));
      last = m.index + m[0].length;
    }
    if (last < s.length) frag.append(s.slice(last));
    return frag;
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = el('textarea', { class: 'offscreen', readonly: '' });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    try {
      if (!document.execCommand('copy')) throw new Error('copy refused');
    } finally {
      ta.remove();
    }
  }

  // The value copied is always the whole value given here.
  function copyButton(value, what) {
    const b = el('button', { type: 'button', class: 'copy', title: 'Copy the whole ' + what, 'aria-label': 'Copy the whole ' + what }, 'Copy');
    b.addEventListener('click', (ev) => {
      ev.stopPropagation();
      copyText(String(value)).then(
        () => { b.textContent = 'Copied'; },
        () => { b.textContent = 'Failed'; })
        .finally(() => setTimeout(() => { b.textContent = 'Copy'; }, 1200));
    });
    return b;
  }

  // Visually start…end; the DOM text stays whole.
  function shortId(id) {
    const t = String(id || '');
    const tail = Math.min(8, t.length);
    return el('span', { class: 'short-id', title: t },
      el('span', { class: 'short-id-start' }, t.slice(0, t.length - tail)),
      el('span', { class: 'short-id-end' }, t.slice(t.length - tail)));
  }

  function idRow(id, what) {
    return el('div', { class: 'id-row' }, shortId(id), copyButton(id, what));
  }

  function pill(n, label) {
    return el('span', { class: 'pill' }, el('b', null, String(n || 0)), label);
  }

  function countPills(c) {
    c = c || {};
    return [pill(c.observations, 'obs'), pill(c.claims, 'claims'), pill(c.anchors, 'anchors'), pill(c.triples, 'triples')];
  }

  // ---- text measurement for SVG labels ----

  const measureCtx = document.createElement('canvas').getContext('2d');

  function textWidth(text, font) {
    measureCtx.font = font;
    return measureCtx.measureText(text).width;
  }

  // At most maxLines lines of width, the last one ending in … when cut.
  function wrapLines(text, font, width, maxLines) {
    const words = String(text || '').replace(/\s+/g, ' ').trim().split(' ').filter(Boolean);
    const lines = [];
    let cur = '';
    while (words.length && lines.length < maxLines) {
      const w = words[0];
      const cand = cur ? cur + ' ' + w : w;
      if (textWidth(cand, font) <= width) {
        cur = cand;
        words.shift();
        continue;
      }
      if (cur) {
        lines.push(cur);
        cur = '';
        continue;
      }
      let j = w.length - 1;
      while (j > 1 && textWidth(w.slice(0, j), font) > width) j--;
      lines.push(w.slice(0, j));
      words[0] = w.slice(j);
    }
    if (cur) lines.push(cur);
    if (words.length && lines.length) {
      let last = lines[lines.length - 1];
      while (last && textWidth(last + '…', font) > width) last = last.slice(0, -1);
      lines[lines.length - 1] = last.trimEnd() + '…';
    }
    return lines.length ? lines : [''];
  }

  function svgText(x, y, text, cls, anchor) {
    const t = svgEl('text', { x, y, class: cls, 'text-anchor': anchor || 'start' });
    t.textContent = text;
    return t;
  }

  function arrowDefs(prefix) {
    const defs = svgEl('defs');
    for (const t of EDGE_TYPES) {
      const m = svgEl('marker', { id: `${prefix}-arrow-${t}`, viewBox: '0 0 10 10', refX: 10, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' });
      m.append(svgEl('path', { d: 'M0,0 L10,5 L0,10 z', class: 'arrow arrow-' + t }));
      defs.append(m);
    }
    return defs;
  }

  // A visible path plus a wide transparent one that takes the hover.
  function edgeEl(e, d, prefix) {
    const g = svgEl('g', { class: 'edge-g', 'data-from': e.from, 'data-to': e.to, 'data-type': e.type });
    g.append(svgEl('path', { d, class: 'edge-hit' }),
      svgEl('path', { d, class: 'edge edge-' + e.type, 'marker-end': `url(#${prefix}-arrow-${e.type})` }));
    return g;
  }

  // ---- time ----

  // Muninn stamps carry nanoseconds; Date.parse is only specified down to milliseconds.
  function parseTime(iso) {
    return Date.parse(String(iso || '').replace(/(\.\d{3})\d+/, '$1'));
  }

  function shortIdText(id) {
    return String(id || '').slice(-8);
  }

  function fmtDuration(ms) {
    if (ms < 10000) return (ms / 1000).toFixed(1) + ' s';
    const s = Math.round(ms / 1000);
    if (s < 3600) return Math.floor(s / 60) + ' min ' + (s % 60) + ' s';
    if (s < 86400) return Math.floor(s / 3600) + ' h ' + Math.floor((s % 3600) / 60) + ' min';
    return Math.floor(s / 86400) + ' d ' + Math.floor((s % 86400) / 3600) + ' h';
  }

  function eventClock(t) {
    const evs = state.events;
    const d = new Date(t);
    const oneDay = evs.length && new Date(evs[0].t).toDateString() === new Date(evs[evs.length - 1].t).toDateString();
    return oneDay ? clock(d) : d.toLocaleString([], { dateStyle: 'short', timeStyle: 'medium' });
  }

  // ---- tooltip ----

  const tipEl = $('tip');

  function placeTip(ev) {
    const x = Math.max(4, Math.min(ev.clientX + 14, window.innerWidth - tipEl.offsetWidth - 8));
    tipEl.style.left = x + 'px';
    tipEl.style.top = (ev.clientY + 16) + 'px';
  }

  function showTip(ev, text) {
    tipEl.textContent = text;
    tipEl.hidden = false;
    placeTip(ev);
  }

  function hideTip() {
    tipEl.hidden = true;
  }

  // ---- sessions ----

  function sessionsSignature(list) {
    return JSON.stringify(list.map((s) => [s.id, s.counts, s.closed_at || '', s.owner_label || '']));
  }

  function countsOf(id) {
    const s = state.sessions.find((x) => x.id === id);
    return s ? JSON.stringify(s.counts) : null;
  }

  function renderSessions() {
    const pane = $('sessions-pane');
    const top = pane.scrollTop;
    const ul = $('sessions');
    if (state.sessions.length === 0) {
      ul.replaceChildren(el('li', { class: 'muted' }, 'No session in this Muninn database yet.'));
      return;
    }
    ul.replaceChildren(...state.sessions.slice().reverse().map(sessionCard));
    pane.scrollTop = top;
  }

  function sessionCard(s) {
    const current = s.id === state.sessionId;
    const main = el('button', { type: 'button', class: 'card-main', title: s.title || '', 'aria-current': current ? 'true' : null,
      onclick: () => selectSession(s.id) },
    el('span', { class: 'card-title' }, s.title || '(untitled)'),
    el('span', { class: 'small muted' }, localDate(s.created_at), s.closed_at ? ' → ' + localDate(s.closed_at) : null),
    s.owner_label ? el('span', { class: 'small muted', title: 'server process holding the session' }, s.owner_label) : null,
    el('span', { class: 'pills' }, ...countPills(s.counts), s.closed_at ? null : el('span', { class: 'pill pill-active' }, 'active')));
    return el('li', { class: 'card' + (current ? ' current' : '') }, main, idRow(s.id, 'session id'));
  }

  function renderSessionHead() {
    const s = state.sessions.find((x) => x.id === state.sessionId);
    const title = $('session-title');
    const meta = $('session-meta');
    if (!state.sessionId) {
      title.textContent = 'No session selected';
      title.title = '';
      meta.replaceChildren();
      return;
    }
    title.textContent = s ? s.title : state.sessionId;
    title.title = s ? s.title : '';
    meta.replaceChildren(
      idRow(state.sessionId, 'session id'),
      s ? el('span', { class: 'small muted' }, dateEl(s.created_at), s.closed_at ? ' → ' : ' · active', s.closed_at ? dateEl(s.closed_at) : null) : null,
      s && s.owner_label ? el('span', { class: 'small muted', title: 'server process holding the session' }, s.owner_label) : null,
      s ? el('span', { class: 'pills' }, ...countPills(s.counts)) : null);
  }

  // One request at a time, whoever asks.
  let chain = Promise.resolve();
  function serial(fn) {
    const p = chain.then(() => fn(), () => fn());
    chain = p.catch(() => {});
    return p;
  }

  function selectSession(id) {
    stopReplay();
    return serial(async () => {
      state.sessionId = id;
      state.selected = null;
      state.view = null;
      state.tl = null;
      state.known = { sessionId: null, ids: new Set() };
      indexCheck(null);
      state.checkSel = null;
      renderSessions();
      renderSessionHead();
      renderChecks();
      $('detail').replaceChildren(el('p', { class: 'muted' }, 'Click a node.'));
      await loadGraph(false);
    }).catch((err) => setStatus(err.message, true));
  }

  // keep: a reload of the session on screen, whose selection, filter and
  // scroll positions stay as they are.
  async function loadGraph(keep) {
    const id = state.sessionId;
    if (!id) return;
    const base = '/api/sessions/' + encodeURIComponent(id);
    const [g, rep] = await Promise.all([
      getJSON(base + '/graph'),
      getJSON(base + '/check').catch((err) => ({ error: err.message })),
    ]);
    if (id !== state.sessionId) return;

    const scroll = { triples: $('triples-scroll').scrollTop, checks: $('tab-checks').scrollTop, detail: $('detail-pane').scrollTop };

    indexGraph(g);
    indexCheck(rep);

    const ids = new Set([...g.observations.map((o) => o.id), ...g.claims.map((c) => c.id), ...g.triples.map((t) => t.id)]);
    state.fresh = new Set();
    if (state.known.sessionId === id) for (const x of ids) if (!state.known.ids.has(x)) state.fresh.add(x);
    state.known = { sessionId: id, ids };

    renderSessionHead();
    renderGraph(g);
    renderTimeline();
    renderTriples();
    renderChecks();
    renderReplayBar();
    state.fresh = new Set();

    const sel = state.selected;
    if (sel && sel.type === 'claim') {
      highlight(sel.id);
      showClaim(sel.id);
    } else if (sel && sel.type === 'observation') {
      highlight(sel.id);
      if (!keep) await showObservation(sel.id);
    } else if (g.observations.length === 0 && g.claims.length === 0) {
      $('detail').replaceChildren(el('p', { class: 'muted' }, 'This session is empty.'));
    } else if (!keep) {
      $('detail').replaceChildren(el('p', { class: 'muted' }, 'Click a node.'));
    }

    if (keep) {
      $('triples-scroll').scrollTop = scroll.triples;
      $('tab-checks').scrollTop = scroll.checks;
      $('detail-pane').scrollTop = scroll.detail;
    }
  }

  // ---- checks ----

  const SEVERITY_RANK = { warning: 1, error: 2 };

  function vkey(v) {
    return [v.rule, v.claims.join(','), v.observations.join(','), v.witness.join(',')].join('|');
  }

  // A selected violation that is gone from a reloaded check is dropped.
  function indexCheck(rep) {
    state.check = rep;
    if (!rep) state.checkedAt = null;
    else if (!rep.error) state.checkedAt = new Date();
    state.flags = new Map();
    const vs = (rep && rep.violations) || [];
    for (const v of vs) {
      for (const id of [...v.claims, ...v.observations]) {
        const cur = state.flags.get(id);
        if (!cur || SEVERITY_RANK[v.severity] > SEVERITY_RANK[cur]) state.flags.set(id, v.severity);
      }
    }
    if (state.checkSel && !vs.some((v) => vkey(v) === state.checkSel)) state.checkSel = null;
    const v = selectedViolation();
    state.checkHl = new Set(v ? [...v.claims, ...v.observations, ...v.witness] : []);
  }

  function selectedViolation() {
    const vs = (state.check && state.check.violations) || [];
    return state.checkSel ? vs.find((v) => vkey(v) === state.checkSel) || null : null;
  }

  // The legend holds each rule's summary, in the words of trace_check.
  function ruleSummary(id) {
    for (const dt of document.querySelectorAll('#legend-checks dt')) {
      if (dt.dataset.rule === id && dt.nextElementSibling) return dt.nextElementSibling.textContent;
    }
    return '';
  }

  function plural(n, word) {
    return n + ' ' + word + (n === 1 ? '' : 's');
  }

  function renderChecks() {
    const box = $('checks');
    const sum = $('checks-summary');
    const count = $('checks-count');
    const rep = state.check;
    count.textContent = '';
    count.className = 'tab-count';
    sum.textContent = '';
    sum.className = 'small muted';
    $('checks-ran').textContent = state.checkedAt ? 'checked at ' + clock(state.checkedAt) : '';
    renderRunCheck();
    if (!state.sessionId || !rep) {
      box.replaceChildren(el('p', { class: 'muted' }, state.sessionId ? 'Loading…' : 'No session selected.'));
      return;
    }
    if (rep.error) {
      box.replaceChildren(el('p', { class: 'error' }, rep.error));
      return;
    }
    const c = rep.counts;
    if (rep.total) {
      count.textContent = String(rep.total);
      count.className = 'tab-count ' + (c.errors ? 'sev-error' : 'sev-warning');
    }
    sum.textContent = plural(c.errors, 'error') + ' · ' + plural(c.warnings, 'warning') + (rep.truncated ? ` · ${rep.returned} of ${rep.total} shown` : '');
    if (!rep.violations.length) {
      box.replaceChildren(el('p', { class: 'muted' }, 'Every rule holds for this session.'));
      return;
    }
    const groups = [];
    for (const rc of c.by_rule) {
      const vs = rep.violations.filter((v) => v.rule === rc.rule);
      if (!vs.length) continue;
      const summary = ruleSummary(rc.rule);
      groups.push(el('section', { class: 'check-group' },
        el('h3', { class: 'check-head' },
          el('span', { class: 'badge sev-' + rc.severity }, rc.severity),
          el('span', null, rc.rule + ' ' + rc.name),
          el('span', { class: 'small muted' }, plural(rc.count, 'violation') + (rc.enforced ? ' · refused by trace_claim' : ''))),
        summary ? el('p', { class: 'small muted check-summary' }, summary) : null,
        el('ul', { class: 'check-list' }, ...vs.map((v) => el('li', null, checkItem(v))))));
    }
    box.replaceChildren(...groups);
    paintCheck();
  }

  function checkItem(v) {
    const sep = v.witness_is === 'path' || v.witness_is === 'cycle' ? ' → ' : ', ';
    const chainEl = el('span', { class: 'check-chain' });
    v.witness.forEach((id, i) => {
      if (i) chainEl.append(sep);
      chainEl.append(nodeRef(id));
    });
    if (!v.witness.length) chainEl.append('none');
    return el('button', { type: 'button', class: 'check-item', 'data-key': vkey(v), onclick: () => selectViolation(v) },
      el('span', { class: 'check-msg' }, v.message),
      el('span', { class: 'small' }, el('span', { class: 'muted' }, v.witness_is + ': '), chainEl));
  }

  // The end of the id on screen, the whole id in the title.
  function nodeRef(id) {
    const c = state.claims.get(id);
    const o = state.observations.get(id);
    return el('span', { class: 'check-ref', title: id },
      el('span', { class: 'mono' }, shortIdText(id)), ' ' + (c ? c.kind : o ? o.tool : 'unknown'));
  }

  function selectViolation(v) {
    const claim = v.claims.find((id) => state.claims.has(id));
    const obs = v.observations.find((id) => state.observations.has(id));
    state.checkSel = vkey(v);
    if (claim) select('claim', claim, false, true);
    else if (obs) select('observation', obs, false, true);
    paintCheck();
  }

  function paintCheck() {
    const v = selectedViolation();
    state.checkHl = new Set(v ? [...v.claims, ...v.observations, ...v.witness] : []);
    for (const n of $('graph').querySelectorAll('.node')) n.classList.toggle('check-hl', state.checkHl.has(n.getAttribute('data-id')));
    for (const n of $('timeline').querySelectorAll('.tl-event')) n.classList.toggle('check-hl', state.checkHl.has(n.getAttribute('data-id')));
    for (const b of $('checks').querySelectorAll('.check-item')) b.classList.toggle('selected', b.dataset.key === state.checkSel);
  }

  function renderRunCheck() {
    const b = $('run-check');
    b.disabled = !state.sessionId || !!state.replay || state.checking;
    b.textContent = state.checking ? 'Checking…' : 'Run check';
  }

  // Asks /check alone for the session on screen; the graph is left as it is.
  function runCheck() {
    const id = state.sessionId;
    if (!id || state.replay || state.checking) return;
    state.checking = true;
    renderRunCheck();
    serial(async () => {
      if (id !== state.sessionId) return;
      const rep = await getJSON('/api/sessions/' + encodeURIComponent(id) + '/check');
      if (id !== state.sessionId) return;
      indexCheck(rep);
      renderChecks();
      paintFlags();
      renderTimeline();
    }).catch((err) => {
      if (id !== state.sessionId) return;
      const sum = $('checks-summary');
      sum.textContent = 'Check failed: ' + err.message;
      sum.className = 'small error';
    }).finally(() => {
      state.checking = false;
      renderRunCheck();
    });
  }

  // Redraws the badges of the graph nodes in place; the timeline redraws its own.
  function paintFlags() {
    for (const [id, node] of state.graphEls.nodes) {
      const body = node.querySelector('.node-body');
      if (!body) continue;
      for (const f of body.querySelectorAll('.flag')) f.remove();
      const flag = flagEl(id, NODE_W - 10, 10, 6);
      if (flag) body.append(flag);
    }
  }

  // A red or amber badge on a node named by a violation.
  function flagEl(id, cx, cy, r) {
    const sev = state.flags.get(id);
    if (!sev) return null;
    const c = svgEl('circle', { cx, cy, r, class: 'flag flag-' + sev });
    const tip = svgEl('title');
    tip.textContent = 'Checks: a violation of severity ' + sev + ' names this node';
    c.append(tip);
    return c;
  }

  // ---- session data ----

  function indexGraph(g) {
    state.graph = g;
    state.claims = new Map(g.claims.map((c) => [c.id, c]));
    state.observations = new Map(g.observations.map((o) => [o.id, o]));
    state.events = buildEvents(g);
    state.eventById = new Map(state.events.map((e) => [e.id, e]));
    state.retractedBy = new Map();
    for (const c of g.claims) if (c.retracted_by) state.retractedBy.set(c.id, c.retracted_by);
    for (const e of g.edges) if (e.type === 'retracts' && !state.retractedBy.has(e.to)) state.retractedBy.set(e.to, e.from);
  }

  function cmpStr(a, b) {
    return a < b ? -1 : a > b ? 1 : 0;
  }

  // Observations and claims by created_at; at the same instant observations
  // first, then by id. The raw stamp breaks ties below the millisecond.
  function buildEvents(g) {
    const evs = [];
    for (const o of g.observations) evs.push({ type: 'observation', id: o.id, iso: o.created_at || '', data: o, lane: 0 });
    for (const c of g.claims) evs.push({ type: 'claim', id: c.id, iso: c.created_at || '', data: c, lane: 1 + Math.max(0, KINDS.indexOf(c.kind)) });
    let first = Infinity;
    for (const e of evs) {
      e.t = parseTime(e.iso);
      if (Number.isFinite(e.t)) first = Math.min(first, e.t);
    }
    for (const e of evs) if (!Number.isFinite(e.t)) e.t = Number.isFinite(first) ? first : 0;
    evs.sort((a, b) => (a.t - b.t) || cmpStr(a.iso, b.iso)
      || (a.type === b.type ? 0 : a.type === 'observation' ? -1 : 1) || cmpStr(a.id, b.id));
    evs.forEach((e, i) => {
      e.index = i;
      e.sid = shortIdText(e.id);
      const idW = textWidth(e.sid + ' ', FONT_TL);
      e.text = wrapLines(e.type === 'observation' ? e.data.tool : e.data.text, FONT_TL, Math.max(32, TL.labelMax - idW), 1)[0];
      e.labelW = idW + textWidth(e.text, FONT_TL);
    });
    return evs;
  }

  // Not yet created at the current replay step.
  function isFuture(id) {
    const r = state.replay;
    if (!r) return false;
    const e = state.eventById.get(id);
    return !!e && e.index > r.k;
  }

  // In a replay, a claim is retracted from the step of its retraction on.
  function isRetracted(id) {
    const c = state.claims.get(id);
    if (!c) return false;
    const by = state.retractedBy.get(id);
    if (!state.replay || !by || !state.eventById.has(by)) return c.status === 'retracted';
    return !isFuture(by);
  }

  function willBeRetracted(id) {
    const c = state.claims.get(id);
    return !!c && (c.status === 'retracted' || state.retractedBy.has(id));
  }

  function laneClass(lane) {
    return lane === 0 ? 'node-observation' : 'kind-' + KINDS[lane - 1];
  }

  // ---- graph ----

  function layers(g) {
    const depth = new Map();
    const visiting = new Set();
    function d(id) {
      if (depth.has(id)) return depth.get(id);
      const c = state.claims.get(id);
      if (!c || visiting.has(id)) return 0;
      visiting.add(id);
      let m = 0;
      for (const p of c.derives_from) m = Math.max(m, d(p));
      visiting.delete(id);
      depth.set(id, m + 1);
      return m + 1;
    }
    for (const c of g.claims) d(c.id);

    let top = 0;
    for (const c of g.claims) if (c.kind !== 'conclusion') top = Math.max(top, depth.get(c.id));
    let conclusionLayer = top + 1;
    for (const c of g.claims) if (c.kind === 'conclusion') conclusionLayer = Math.max(conclusionLayer, depth.get(c.id));

    const rows = [g.observations.map((o) => ({ type: 'observation', id: o.id, data: o }))];
    for (const c of g.claims) {
      const k = c.kind === 'conclusion' ? conclusionLayer : depth.get(c.id);
      while (rows.length <= k) rows.push([]);
      rows[k].push({ type: 'claim', id: c.id, data: c });
    }
    return rows.filter((r, i) => i === 0 || r.length > 0);
  }

  function renderGraph(g) {
    const svg = $('graph');
    svg.replaceChildren();
    state.bounds = null;
    state.graphEls = { nodes: new Map(), edges: [] };
    hideTip();
    const empty = g.observations.length === 0 && g.claims.length === 0;
    $('graph-empty').hidden = !empty;
    if (empty) return;

    const rows = layers(g);
    const pos = new Map();
    const targets = new Map();
    for (const e of g.edges) {
      if (!targets.has(e.from)) targets.set(e.from, []);
      targets.get(e.from).push(e.to);
    }
    // One barycentre pass, bottom-up, to keep edges short.
    rows[0].forEach((n, i) => pos.set(n.id, i));
    for (let k = 1; k < rows.length; k++) {
      const bary = (n) => {
        const ts = (targets.get(n.id) || []).filter((t) => pos.has(t));
        return ts.length ? ts.reduce((a, t) => a + pos.get(t), 0) / ts.length : Infinity;
      };
      rows[k] = rows[k].map((n, i) => ({ n, b: bary(n), i }))
        .sort((x, y) => (x.b - y.b) || (x.i - y.i))
        .map((x) => x.n);
      rows[k].forEach((n, i) => pos.set(n.id, i));
    }

    const widest = Math.max(1, ...rows.map((r) => r.length));
    const width = MARGIN * 2 + widest * NODE_W + (widest - 1) * GAP_X;
    const height = MARGIN * 2 + rows.length * NODE_H + (rows.length - 1) * GAP_Y;
    state.bounds = { w: width, h: height };

    const box = new Map();
    rows.forEach((row, k) => {
      const rowW = row.length * NODE_W + (row.length - 1) * GAP_X;
      const x0 = (width - rowW) / 2;
      const y = height - MARGIN - NODE_H - k * (NODE_H + GAP_Y);
      row.forEach((n, i) => box.set(n.id, { x: x0 + i * (NODE_W + GAP_X), y, k, n }));
    });

    const edgeLayer = svgEl('g', { class: 'edges' });
    for (const d of graphEdges(g, box)) {
      const el = edgeEl(d.e, d.path, 'g');
      state.graphEls.edges.push({ el, from: d.e.from, to: d.e.to });
      edgeLayer.append(el);
    }

    const nodeLayer = svgEl('g', { class: 'nodes' });
    for (const { x, y, n } of box.values()) {
      const el = graphNode(n, x, y);
      state.graphEls.nodes.set(n.id, el);
      nodeLayer.append(el);
    }

    const vp = svgEl('g', { id: 'viewport' });
    vp.append(edgeLayer, nodeLayer);
    svg.append(arrowDefs('g'), vp);
    paintGraphState();
    refocus(svg);
    if (state.view) applyView();
    else fitView();
  }

  // The ends of the edges leaving or entering one node are spread along its
  // border, ordered by where the other end lies, so arrowheads never sit on
  // one another; an edge that skips layers bows sideways off the others.
  function graphEdges(g, box) {
    const list = [];
    const outs = new Map();
    const ins = new Map();
    const push = (m, k, v) => {
      if (!m.has(k)) m.set(k, []);
      m.get(k).push(v);
    };
    for (const e of g.edges) {
      const a = box.get(e.from);
      const b = box.get(e.to);
      if (!a || !b) continue;
      const d = { e, a, b };
      list.push(d);
      push(outs, e.from, d);
      push(ins, e.to, d);
    }
    const spread = (ds, key, own, other) => {
      ds.sort((p, q) => other(p).x - other(q).x);
      ds.forEach((d, i) => { d[key] = own(d).x + PORT_INSET + (NODE_W - 2 * PORT_INSET) * (i + 1) / (ds.length + 1); });
    };
    for (const ds of outs.values()) spread(ds, 'sx', (d) => d.a, (d) => d.b);
    for (const ds of ins.values()) spread(ds, 'tx', (d) => d.b, (d) => d.a);

    for (const d of list) {
      const { a, b, sx, tx } = d;
      if (a.y === b.y) {
        const y = a.y + NODE_H;
        d.path = `M${r1(sx)},${y} C${r1(sx)},${y + 48} ${r1(tx)},${y + 48} ${r1(tx)},${y}`;
        continue;
      }
      const down = a.y < b.y;
      const ay = down ? a.y + NODE_H : a.y;
      const by = down ? b.y : b.y + NODE_H;
      const dy = by - ay;
      const skip = Math.abs(a.k - b.k) - 1;
      const bow = skip > 0 ? (tx >= sx ? 1 : -1) * Math.min(96, 28 * skip) : 0;
      d.path = `M${r1(sx)},${ay} C${r1(sx + bow)},${r1(ay + dy * 0.45)} ${r1(tx + bow)},${r1(by - dy * 0.45)} ${r1(tx)},${by}`;
    }
    return list;
  }

  // Replay visibility and retraction state, without moving anything.
  function paintGraphState() {
    $('graph').classList.toggle('replaying', !!state.replay);
    for (const [id, n] of state.graphEls.nodes) {
      n.classList.toggle('future', isFuture(id));
      n.classList.toggle('retracted', isRetracted(id));
    }
    for (const e of state.graphEls.edges) e.el.classList.toggle('future', isFuture(e.from) || isFuture(e.to));
  }

  function graphNode(n, x, y) {
    // Strike and note are drawn for any claim retracted by the end of the
    // session; the retracted class decides whether they show yet.
    const strikable = n.type === 'claim' && willBeRetracted(n.id);
    const cls = ['node', n.type === 'observation' ? 'node-observation' : 'kind-' + n.data.kind];
    if (state.fresh.has(n.id)) cls.push('fresh');
    if (state.selected && state.selected.id === n.id) cls.push('selected');
    if (state.checkHl.has(n.id)) cls.push('check-hl');
    const gEl = svgEl('g', { class: cls.join(' '), transform: `translate(${x},${y})`, tabindex: 0, 'data-id': n.id });
    // Scaled when the node appears in a replay; the outer group keeps the position.
    const body = svgEl('g', { class: 'node-body' });
    gEl.append(body);
    body.append(svgEl('rect', { width: NODE_W, height: NODE_H, rx: 6, ry: 6 }));

    const inner = NODE_W - 2 * NODE_PAD;
    const label = n.type === 'observation' ? n.data.tool : n.data.text;

    wrapLines(label, FONT_LABEL, inner, 2).forEach((line, i) => {
      const ty = 20 + i * 17;
      const t = svgEl('text', { x: NODE_PAD, y: ty, class: 'label' });
      t.textContent = line;
      body.append(t);
      if (strikable) {
        const w = Math.min(inner, textWidth(line, FONT_LABEL));
        body.append(svgEl('line', { x1: NODE_PAD, y1: ty - 4, x2: NODE_PAD + w, y2: ty - 4, class: 'strike' }));
      }
    });
    const s = svgEl('text', { x: NODE_PAD, y: NODE_H - 9, class: 'sublabel' });
    if (n.type === 'observation') {
      s.textContent = wrapLines((n.data.complete ? 'complete' : 'partial') + ' · exit ' + n.data.exit_code, FONT_SUB, inner, 1)[0];
    } else {
      const base = n.data.kind + (n.data.confidence ? ' · ' + n.data.confidence : '');
      const note = strikable ? ' · retracted' : '';
      s.textContent = wrapLines(base, FONT_SUB, inner - textWidth(note, FONT_SUB), 1)[0];
      if (note) {
        const ts = svgEl('tspan', { class: 'retracted-note' });
        ts.textContent = note;
        s.append(ts);
      }
    }
    body.append(s);
    const flag = flagEl(n.id, NODE_W - 10, 10, 6);
    if (flag) body.append(flag);

    const tip = svgEl('title');
    tip.textContent = n.type === 'observation' ? n.data.tool + ' ' + n.id : n.data.text;
    gEl.append(tip);

    const go = () => select(n.type, n.id);
    gEl.addEventListener('click', go);
    gEl.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); go(); } });
    return gEl;
  }

  // ---- zoom and pan ----

  function applyView() {
    const vp = $('viewport');
    if (!vp || !state.view) return;
    const v = state.view;
    vp.setAttribute('transform', `translate(${v.x},${v.y}) scale(${v.k})`);
  }

  // Fits the whole graph; waits for the tab to be visible when it is not.
  function fitView() {
    if (!state.bounds) return;
    const wrap = $('graph-wrap');
    const W = wrap.clientWidth;
    const H = wrap.clientHeight;
    if (!W || !H) {
      state.view = null;
      return;
    }
    const k = Math.max(0.05, Math.min(1, W / state.bounds.w, H / state.bounds.h));
    state.view = { k, x: (W - state.bounds.w * k) / 2, y: (H - state.bounds.h * k) / 2 };
    applyView();
  }

  // h.active() says whether there is something to move, h.start() snapshots
  // the view when a drag starts, h.move() and h.wheel() change it.
  function setupPanZoom(svg, h) {
    let drag = null;
    let swallowClick = false;

    svg.addEventListener('wheel', (ev) => {
      if (!h.active()) return;
      ev.preventDefault();
      const r = svg.getBoundingClientRect();
      h.wheel(ev.clientX - r.left, ev.clientY - r.top, ev, ev.deltaMode === 1 ? 0.05 : 0.0015);
    }, { passive: false });

    svg.addEventListener('pointerdown', (ev) => {
      swallowClick = false;
      if (ev.button !== 0 || !h.active()) return;
      drag = { id: ev.pointerId, sx: ev.clientX, sy: ev.clientY, from: h.start(), moved: false };
    });

    svg.addEventListener('pointermove', (ev) => {
      if (!drag || ev.pointerId !== drag.id) return;
      const dx = ev.clientX - drag.sx;
      const dy = ev.clientY - drag.sy;
      if (!drag.moved) {
        if (Math.hypot(dx, dy) < 4) return;
        // Captured only once it is a drag, so that a plain click still reaches its node.
        drag.moved = true;
        svg.setPointerCapture(ev.pointerId);
        svg.classList.add('panning');
        hideTip();
      }
      h.move(drag.from, dx, dy);
    });

    const end = (ev) => {
      if (!drag || ev.pointerId !== drag.id) return;
      if (drag.moved) {
        swallowClick = true;
        svg.classList.remove('panning');
      }
      drag = null;
    };
    svg.addEventListener('pointerup', end);
    svg.addEventListener('pointercancel', end);
    svg.addEventListener('click', (ev) => {
      if (swallowClick) {
        swallowClick = false;
        ev.stopPropagation();
      }
    }, true);
  }

  function setupGraphPanZoom() {
    setupPanZoom($('graph'), {
      active: () => !!state.view,
      start: () => ({ x: state.view.x, y: state.view.y }),
      move: (from, dx, dy) => {
        state.view.x = from.x + dx;
        state.view.y = from.y + dy;
        applyView();
      },
      wheel: (px, py, ev, step) => {
        const v = state.view;
        const k = Math.min(4, Math.max(0.05, v.k * Math.exp(-ev.deltaY * step)));
        v.x = px - (px - v.x) * (k / v.k);
        v.y = py - (py - v.y) * (k / v.k);
        v.k = k;
        applyView();
      },
    });
    $('fit').addEventListener('click', fitView);
  }

  // The time axis zooms and pans; dragging up or down scrolls the lanes.
  function setupTimelinePanZoom() {
    setupPanZoom($('timeline'), {
      active: () => !!state.tl,
      start: () => ({ t0: state.tl.t0, t1: state.tl.t1, dy: state.tl.dy }),
      move: (from, dx, dy) => {
        const ms = (from.t1 - from.t0) / tlPlotWidth();
        Object.assign(state.tl, { t0: from.t0 - dx * ms, t1: from.t1 - dx * ms, dy: from.dy + dy, fitted: false });
        requestTimeline();
      },
      wheel: (px, py, ev, step) => {
        const tl = state.tl;
        const plotW = tlPlotWidth();
        const ms = (tl.t1 - tl.t0) / plotW;
        if (Math.abs(ev.deltaX) > Math.abs(ev.deltaY)) {
          const shift = ev.deltaX * (ev.deltaMode === 1 ? 16 : 1) * ms;
          tl.t0 += shift;
          tl.t1 += shift;
        } else {
          const evs = state.events;
          const span = Math.max(1000, evs[evs.length - 1].t - evs[0].t);
          const next = Math.min(span * 4 / plotW, Math.max(TL_MIN_RANGE_MS / plotW, ms * Math.exp(ev.deltaY * step)));
          const at = tl.t0 + (px - TL.left) * ms;
          tl.t0 = at - (px - TL.left) * next;
          tl.t1 = tl.t0 + plotW * next;
        }
        tl.fitted = false;
        requestTimeline();
      },
    });
    $('tl-fit').addEventListener('click', () => {
      state.tl = null;
      renderTimeline();
    });
  }

  // ---- hover: a node's edges stand out, an edge names its ends ----

  function focusLinks(svg, id) {
    svg.dataset.hover = id;
    svg.classList.add('linking');
    const near = new Set([id]);
    for (const e of svg.querySelectorAll('.edge-g')) {
      const on = e.dataset.from === id || e.dataset.to === id;
      e.classList.toggle('linked', on);
      if (on) {
        near.add(e.dataset.from);
        near.add(e.dataset.to);
      }
    }
    for (const n of svg.querySelectorAll('[data-id]')) n.classList.toggle('linked', near.has(n.getAttribute('data-id')));
  }

  function clearLinks(svg) {
    delete svg.dataset.hover;
    svg.classList.remove('linking');
  }

  // After a redraw under a still pointer.
  function refocus(svg) {
    const id = svg.dataset.hover;
    if (!id) return;
    const there = Array.from(svg.querySelectorAll('[data-id]')).some((n) => n.getAttribute('data-id') === id);
    if (there) focusLinks(svg, id);
    else clearLinks(svg);
  }

  function setupHover(svg) {
    svg.addEventListener('pointerover', (ev) => {
      if (svg.classList.contains('panning')) return;
      const t = ev.target instanceof Element ? ev.target : null;
      const edge = t && t.closest('.edge-g');
      const node = t && !edge && t.closest('[data-id]');
      if (edge) showTip(ev, `${edge.dataset.type}: ${shortIdText(edge.dataset.from)} → ${shortIdText(edge.dataset.to)}`);
      else hideTip();
      if (node) focusLinks(svg, node.getAttribute('data-id'));
      else if (!edge) clearLinks(svg);
    });
    svg.addEventListener('pointermove', (ev) => { if (!tipEl.hidden) placeTip(ev); });
    svg.addEventListener('pointerleave', () => {
      hideTip();
      clearLinks(svg);
    });
  }

  // ---- timeline ----

  function tlPlotWidth() {
    return Math.max(40, $('timeline-wrap').clientWidth - TL.left - TL.right);
  }

  // The whole session, with room on the right for the last label.
  function tlFit(plotW) {
    const evs = state.events;
    const first = evs[0].t;
    const last = evs[evs.length - 1].t;
    const extra = Math.max(0, 1000 - (last - first));
    const a = first - extra / 2;
    const b = last + extra / 2;
    const xa = 16;
    const xb = Math.max(xa + 40, plotW - Math.min(TL.labelMax, plotW * 0.4));
    const ms = (b - a) / (xb - xa);
    const t0 = a - xa * ms;
    return { t0, t1: t0 + plotW * ms, dy: 0, fitted: true };
  }

  // Ticks on round local times, at least TICK_MIN_PX apart.
  function timeTicks(t0, t1, msPerPx) {
    const step = TICK_STEPS.find((s) => s / msPerPx >= TICK_MIN_PX) || TICK_STEPS[TICK_STEPS.length - 1];
    const ticks = [];
    const d = new Date(t0);
    d.setHours(0, 0, 0, 0);
    if (step >= DAY_MS) {
      if (d.getTime() < t0) d.setDate(d.getDate() + 1);
      for (let i = 0; i < 400 && d.getTime() <= t1; i++) {
        ticks.push(d.getTime());
        d.setDate(d.getDate() + step / DAY_MS);
      }
    } else {
      const base = d.getTime();
      let t = base + Math.ceil((t0 - base) / step) * step;
      for (let i = 0; i < 400 && t <= t1; i++, t += step) ticks.push(t);
    }
    return { step, ticks };
  }

  function tickLabel(t, step) {
    const d = new Date(t);
    if (step >= DAY_MS) return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
    const opts = { hour: '2-digit', minute: '2-digit', hour12: false };
    if (step < 60000) opts.second = '2-digit';
    let s = d.toLocaleTimeString([], opts);
    if (step < 1000) s += '.' + String(d.getMilliseconds()).padStart(3, '0');
    return s;
  }

  // From the source up and over, into the target from above; both ends stop
  // on the marker circles so the arrowhead shows.
  function arcPath(s, t) {
    const dx = t.x - s.x;
    const lift = Math.min(90, 16 + Math.abs(dx) * 0.2 + Math.abs(t.y - s.y) * 0.1);
    const c = { x: Math.abs(dx) < 2 ? s.x - 40 : (s.x + t.x) / 2, y: Math.min(s.y, t.y) - lift };
    const toward = (p, dist) => {
      const vx = c.x - p.x;
      const vy = c.y - p.y;
      const len = Math.hypot(vx, vy) || 1;
      return { x: p.x + vx / len * dist, y: p.y + vy / len * dist };
    };
    const a = toward(s, TL.r + 1);
    const b = toward(t, TL.r + 1.5);
    return `M${r1(a.x)},${r1(a.y)} Q${r1(c.x)},${r1(c.y)} ${r1(b.x)},${r1(b.y)}`;
  }

  let tlFrame = 0;
  function requestTimeline() {
    if (!tlFrame) tlFrame = requestAnimationFrame(() => { tlFrame = 0; renderTimeline(); });
  }

  // Drawn in screen coordinates and redrawn on every zoom or pan: labels keep
  // their size and the stacking follows the zoom.
  function renderTimeline() {
    const svg = $('timeline');
    const wrap = $('timeline-wrap');
    const evs = state.events;
    svg.replaceChildren();
    hideTip();
    $('timeline-empty').hidden = evs.length > 0;
    if (!evs.length) {
      state.tl = null;
      return;
    }
    const W = wrap.clientWidth;
    const H = wrap.clientHeight;
    if (!W || !H) return;
    const plotW = Math.max(40, W - TL.left - TL.right);
    if (!state.tl || state.tl.fitted) state.tl = tlFit(plotW);
    const tl = state.tl;
    const ms = Math.max(1e-6, (tl.t1 - tl.t0) / plotW);
    const X = (t) => TL.left + (t - tl.t0) / ms;

    // An event goes in the first sub-row of its lane where its marker and label fit.
    const rowEnds = LANES.map(() => []);
    const counts = LANES.map(() => 0);
    const pos = new Map();
    for (const e of evs) {
      const x = X(e.t);
      const ends = rowEnds[e.lane];
      let row = ends.findIndex((end) => end <= x - TL.r - 4);
      if (row < 0) {
        row = ends.length;
        ends.push(0);
      }
      ends[row] = x + TL.r + 6 + e.labelW;
      counts[e.lane]++;
      pos.set(e.id, { e, x, row, y: 0 });
    }
    const laneH = rowEnds.map((ends) => Math.max(1, ends.length) * TL.rowH + 2 * TL.lanePad);
    const viewH = Math.max(TL.rowH, H - TL.axisH);
    const contentH = TL.top + laneH.reduce((s, h) => s + h, 0);
    // dy 0 keeps the bottom lane on the axis; more scrolls the upper lanes into view.
    tl.dy = Math.min(Math.max(0, contentH - viewH), Math.max(0, tl.dy));
    const laneTop = [];
    let y = viewH - contentH + tl.dy + TL.top;
    for (let l = LANES.length - 1; l >= 0; l--) {
      laneTop[l] = y;
      y += laneH[l];
    }
    for (const p of pos.values()) p.y = laneTop[p.e.lane] + TL.lanePad + p.row * TL.rowH + TL.rowH / 2;

    const defs = arrowDefs('t');
    const clip = (id, x, w) => {
      const c = svgEl('clipPath', { id });
      c.append(svgEl('rect', { x, y: 0, width: w, height: viewH }));
      defs.append(c);
    };
    clip('tl-clip-plot', TL.left, Math.max(0, W - TL.left));
    clip('tl-clip-lanes', 0, W);

    const bands = svgEl('g', { 'clip-path': 'url(#tl-clip-lanes)' });
    LANES.forEach((_, l) => {
      bands.append(svgEl('rect', { x: 0, y: r1(laneTop[l]), width: W, height: laneH[l], class: 'tl-band' + (l % 2 ? ' alt' : '') }));
      bands.append(svgEl('line', { x1: 0, y1: r1(laneTop[l] + laneH[l]), x2: W, y2: r1(laneTop[l] + laneH[l]), class: 'tl-sep' }));
    });

    const grid = svgEl('g', { 'clip-path': 'url(#tl-clip-plot)' });
    const axis = svgEl('g');
    axis.append(svgEl('rect', { x: 0, y: viewH, width: W, height: TL.axisH, class: 'tl-axis-bg' }),
      svgEl('line', { x1: 0, y1: viewH, x2: W, y2: viewH, class: 'tl-axis-line' }));
    const { step, ticks } = timeTicks(tl.t0, tl.t1, ms);
    let lastDay = '';
    for (const t of ticks) {
      const x = r1(X(t));
      if (x < TL.left || x > W) continue;
      grid.append(svgEl('line', { x1: x, y1: 0, x2: x, y2: viewH, class: 'tl-grid' }));
      axis.append(svgEl('line', { x1: x, y1: viewH, x2: x, y2: viewH + 5, class: 'tl-tick' }),
        svgText(x, viewH + 17, tickLabel(t, step), 'tl-tick-label', 'middle'));
      const day = new Date(t).toDateString();
      if (step < DAY_MS && day !== lastDay) {
        axis.append(svgText(x, viewH + 31, new Date(t).toLocaleDateString([], { month: 'short', day: 'numeric' }), 'tl-tick-date', 'middle'));
      }
      lastDay = day;
    }

    const arcs = svgEl('g', { class: 'tl-arcs', 'clip-path': 'url(#tl-clip-plot)' });
    for (const ed of state.graph ? state.graph.edges : []) {
      const s = pos.get(ed.from);
      const t = pos.get(ed.to);
      if (!s || !t) continue;
      if ((s.x < TL.left && t.x < TL.left) || (s.x > W && t.x > W)) continue;
      const g = edgeEl(ed, arcPath(s, t), 't');
      if (isFuture(ed.from) || isFuture(ed.to)) g.classList.add('future');
      arcs.append(g);
    }

    const events = svgEl('g', { 'clip-path': 'url(#tl-clip-plot)' });
    for (const p of pos.values()) {
      if (p.x < TL.left - TL.r - p.e.labelW - 8 || p.x > W + TL.r) continue;
      events.append(timelineEvent(p));
    }

    const cursor = svgEl('g');
    if (state.replay) {
      const cx = r1(X(evs[state.replay.k].t));
      if (cx >= TL.left && cx <= W) cursor.append(svgEl('line', { x1: cx, y1: 0, x2: cx, y2: H, class: 'tl-cursor' }));
    }

    const gutter = svgEl('g', { 'clip-path': 'url(#tl-clip-lanes)' });
    gutter.append(svgEl('rect', { x: 0, y: 0, width: TL.left, height: viewH, class: 'tl-gutter-bg' }),
      svgEl('line', { x1: TL.left, y1: 0, x2: TL.left, y2: viewH, class: 'tl-sep' }));
    LANES.forEach((name, l) => {
      const mid = r1(laneTop[l] + laneH[l] / 2);
      gutter.append(svgEl('circle', { cx: 14, cy: mid, r: 5, class: 'tl-swatch ' + laneClass(l) }));
      const label = svgText(26, mid + 4, name, 'tl-lane-label');
      const n = svgEl('tspan', { class: 'tl-lane-count' });
      n.textContent = ' ' + counts[l];
      label.append(n);
      gutter.append(label);
    });

    svg.append(defs, bands, grid, arcs, events, gutter, axis, cursor);
    refocus(svg);
  }

  function timelineEvent(p) {
    const e = p.e;
    const cls = ['tl-event', laneClass(e.lane)];
    if (isRetracted(e.id)) cls.push('retracted');
    if (isFuture(e.id)) cls.push('future');
    if (state.fresh.has(e.id)) cls.push('fresh');
    if (state.selected && state.selected.id === e.id) cls.push('selected');
    if (state.checkHl.has(e.id)) cls.push('check-hl');
    const g = svgEl('g', { class: cls.join(' '), transform: `translate(${r1(p.x)},${r1(p.y)})`, tabindex: 0, 'data-id': e.id });
    g.append(svgEl('circle', { r: TL.r }));
    const flag = flagEl(e.id, TL.r - 1, -TL.r + 1, 3.5);
    if (flag) g.append(flag);
    const label = svgEl('text', { x: TL.r + 5, y: 4, class: 'tl-label' });
    const sid = svgEl('tspan', { class: 'tl-id' });
    sid.textContent = e.sid + ' ';
    label.append(sid, e.text);
    g.append(label);
    if (e.type === 'claim' && willBeRetracted(e.id)) {
      g.append(svgEl('line', { x1: TL.r + 5, y1: 0, x2: r1(TL.r + 5 + e.labelW), y2: 0, class: 'strike' }));
    }
    const tip = svgEl('title');
    tip.textContent = eventClock(e.t) + ' · ' + (e.type === 'observation' ? e.data.tool + ' ' + e.id : e.data.kind + ': ' + e.data.text);
    g.append(tip);

    const go = () => {
      if (state.replay) {
        pause();
        seek(e.index, false);
      } else {
        select(e.type, e.id);
      }
    };
    g.addEventListener('click', go);
    g.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); go(); } });
    return g;
  }

  // ---- replay ----

  function noMotion() {
    return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }

  function startReplay() {
    if (state.replay || !state.events.length) return;
    // Queued behind any poll in flight, so the graph cannot change under the replay.
    serial(() => {
      if (state.replay || !state.events.length) return;
      state.replay = { k: 0, playing: false, timer: null, note: '' };
      $('refresh').disabled = true;
      renderRunCheck();
      markUpdated();
      seek(0, true);
    });
  }

  function stopReplay() {
    const r = state.replay;
    if (!r) return;
    clearTimeout(r.timer);
    state.replay = null;
    $('refresh').disabled = false;
    renderRunCheck();
    paintGraphState();
    renderTimeline();
    renderReplayBar();
    if (state.live) {
      delay = POLL_MS;
      tick();
    }
  }

  function seek(k, animate) {
    const r = state.replay;
    if (!r) return;
    r.k = Math.max(0, Math.min(state.events.length - 1, k));
    const ev = state.events[r.k];
    followCursor(ev.t);
    select(ev.type, ev.id, true);
    paintGraphState();
    renderTimeline();
    renderReplayBar();
    if (animate) animateStep(ev.id);
  }

  // Keeps the timeline cursor in view when the axis is zoomed in.
  function followCursor(t) {
    const tl = state.tl;
    if (!tl || tl.fitted) return;
    const span = tl.t1 - tl.t0;
    if (t >= tl.t0 + span * 0.05 && t <= tl.t0 + span * 0.85) return;
    tl.t0 = t - span * 0.35;
    tl.t1 = tl.t0 + span;
  }

  function stepDelay(k) {
    const speed = Number(state.replaySpeed) || 1;
    if (state.replayPacing !== 'real') return { ms: REPLAY_EVEN_MS / speed, skipped: 0 };
    const gap = Math.max(0, state.events[k + 1].t - state.events[k].t);
    const ms = gap / speed;
    if (ms > REPLAY_GAP_CAP_MS) return { ms: REPLAY_GAP_CAP_MS, skipped: gap - REPLAY_GAP_CAP_MS * speed };
    return { ms: Math.max(REPLAY_MIN_MS, ms), skipped: 0 };
  }

  function scheduleNext() {
    const r = state.replay;
    if (!r) return;
    clearTimeout(r.timer);
    r.timer = null;
    if (!r.playing) return;
    if (r.k >= state.events.length - 1) {
      pause();
      return;
    }
    const wait = stepDelay(r.k);
    r.note = wait.skipped > 0 ? 'gap skipped: ' + fmtDuration(wait.skipped) : '';
    renderReplayBar();
    r.timer = setTimeout(() => {
      if (state.replay !== r || !r.playing) return;
      seek(r.k + 1, true);
      scheduleNext();
    }, wait.ms);
  }

  function play() {
    const r = state.replay;
    if (!r) return;
    if (r.k >= state.events.length - 1) seek(0, true);
    r.playing = true;
    scheduleNext();
  }

  function pause() {
    const r = state.replay;
    if (!r) return;
    r.playing = false;
    clearTimeout(r.timer);
    r.timer = null;
    r.note = '';
    renderReplayBar();
  }

  function togglePlay() {
    if (!state.replay) return;
    if (state.replay.playing) pause();
    else play();
  }

  function stepBy(d) {
    if (!state.replay) return;
    pause();
    seek(state.replay.k + d, d > 0);
  }

  function jump(k) {
    if (!state.replay) return;
    pause();
    seek(k, false);
  }

  function animateStep(id) {
    if (noMotion() || $('tab-graph').hidden) return;
    const node = state.graphEls.nodes.get(id);
    const body = node && node.querySelector('.node-body');
    if (!body || typeof body.animate !== 'function') return;
    const dur = Math.max(120, Math.min(450, REPLAY_EVEN_MS / (Number(state.replaySpeed) || 1) / 2));
    body.animate([{ opacity: 0, transform: 'scale(0.6)' }, { opacity: 1, transform: 'scale(1)' }], { duration: dur, easing: 'ease-out' });
    for (const e of state.graphEls.edges) {
      if (e.from !== id || e.el.classList.contains('future')) continue;
      const p = e.el.querySelector('.edge');
      let len = 0;
      try { len = p.getTotalLength(); } catch (_) { continue; }
      // The arrowhead would sit at the target before the line reaches it.
      const marker = p.getAttribute('marker-end');
      p.removeAttribute('marker-end');
      const dash = `${len}px ${len}px`;
      const a = p.animate([{ strokeDasharray: dash, strokeDashoffset: `${len}px` }, { strokeDasharray: dash, strokeDashoffset: '0px' }],
        { duration: dur * 1.5, delay: dur / 2, easing: 'ease-in-out', fill: 'backwards' });
      const done = () => { if (marker) p.setAttribute('marker-end', marker); };
      a.onfinish = done;
      a.oncancel = done;
    }
  }

  function renderReplayBar() {
    const r = state.replay;
    const n = state.events.length;
    $('replay-start').hidden = !!r;
    $('replay-start').disabled = n === 0;
    $('replay-controls').hidden = !r;
    if (!r) return;
    const ev = state.events[r.k];
    $('replay-play').textContent = r.playing ? '⏸︎ Pause' : '▶︎ Play';
    $('replay-first').disabled = r.k === 0;
    $('replay-back').disabled = r.k === 0;
    $('replay-fwd').disabled = r.k >= n - 1;
    $('replay-last').disabled = r.k >= n - 1;
    const scrub = $('replay-scrub');
    scrub.max = String(n);
    scrub.value = String(r.k + 1);
    $('replay-readout').textContent = `event ${r.k + 1} / ${n} - ${eventClock(ev.t)} - ${ev.type === 'observation' ? ev.data.tool : ev.data.kind}`;
    $('replay-note').textContent = r.note;
    $('replay-live').hidden = !state.live;
  }

  function setupReplay() {
    const speed = load('replaySpeed', '1');
    const pacing = load('replayPacing', 'even');
    state.replaySpeed = SPEEDS.includes(speed) ? speed : '1';
    state.replayPacing = PACINGS.includes(pacing) ? pacing : 'even';
    $('replay-speed').value = state.replaySpeed;
    $('replay-pacing').value = state.replayPacing;

    $('replay-start').addEventListener('click', startReplay);
    $('replay-stop').addEventListener('click', stopReplay);
    $('replay-play').addEventListener('click', togglePlay);
    $('replay-first').addEventListener('click', () => jump(0));
    $('replay-back').addEventListener('click', () => stepBy(-1));
    $('replay-fwd').addEventListener('click', () => stepBy(1));
    $('replay-last').addEventListener('click', () => jump(state.events.length - 1));
    $('replay-scrub').addEventListener('input', (ev) => jump(Number(ev.target.value) - 1));
    $('replay-speed').addEventListener('change', (ev) => {
      state.replaySpeed = ev.target.value;
      save('replaySpeed', state.replaySpeed);
      scheduleNext();
    });
    $('replay-pacing').addEventListener('change', (ev) => {
      state.replayPacing = ev.target.value;
      save('replayPacing', state.replayPacing);
      scheduleNext();
    });

    document.addEventListener('keydown', (ev) => {
      if (!state.replay || ev.altKey || ev.ctrlKey || ev.metaKey) return;
      const t = ev.target instanceof Element ? ev.target : null;
      if (t && t.closest('input, select, textarea, [contenteditable], #resizer')) return;
      switch (ev.key) {
      case ' ':
        // A focused button or node acts on Space by itself.
        if (t && t.closest('button, .node, .tl-event')) return;
        togglePlay();
        break;
      case 'ArrowLeft': stepBy(-1); break;
      case 'ArrowRight': stepBy(1); break;
      case 'Home': jump(0); break;
      case 'End': jump(state.events.length - 1); break;
      case 'Escape': stopReplay(); break;
      default: return;
      }
      ev.preventDefault();
    });
  }

  function highlight(id) {
    for (const n of $('graph').querySelectorAll('.node')) n.classList.toggle('selected', n.getAttribute('data-id') === id);
    for (const n of $('timeline').querySelectorAll('.tl-event')) n.classList.toggle('selected', n.getAttribute('data-id') === id);
    for (const tr of $('triples').querySelectorAll('tbody tr')) tr.classList.toggle('selected', tr.dataset.claim === id);
  }

  // ---- details ----

  // follow: driven by the replay, which leaves the Details pane as the user set it.
  // fromCheck: selected from a violation, whose highlight stays.
  function select(type, id, follow, fromCheck) {
    state.selected = { type, id };
    if (!fromCheck && state.checkSel) {
      state.checkSel = null;
      paintCheck();
    }
    if (!follow) setDetailCollapsed(false);
    highlight(id);
    $('detail-pane').scrollTop = 0;
    if (type === 'claim') showClaim(id);
    else showObservation(id);
  }

  function observationDetail(id) {
    if (!state.details.has(id)) {
      const p = getJSON('/api/observations/' + encodeURIComponent(id));
      p.catch(() => state.details.delete(id));
      state.details.set(id, p);
    }
    return state.details.get(id);
  }

  function field(dl, name, value, mono) {
    if (value === undefined || value === null || value === '') return;
    dl.append(el('dt', null, name), el('dd', mono ? { class: 'mono' } : null, String(value)));
  }

  function idField(dl, name, value) {
    if (!value) return;
    dl.append(el('dt', null, name), el('dd', null, idRow(value, name)));
  }

  function wholeHash(value, what, extra) {
    return el('div', { class: 'value-stack' },
      el('div', { class: 'value-row' }, el('span', { class: 'hash' }, value), copyButton(value, what)),
      extra || null);
  }

  function hashValue(dl, name, value) {
    if (!value) return;
    dl.append(el('dt', null, name), el('dd', null, wholeHash(value, name)));
  }

  function link(text, onclick) {
    return el('button', { type: 'button', class: 'link mono', onclick }, text);
  }

  function badge(integrity) {
    return el('span', { class: 'badge integrity-' + integrity }, integrity);
  }

  const HASH_VERIFIED = 'verified against observation inputs';
  const HASH_UNVERIFIABLE = 'not verifiable (inside the APK)';

  // A *_sha256 field is verified when the server found it among the hashed
  // inputs of the anchor's observation; otherwise it names a file inside the APK.
  function hashField(dl, name, a) {
    if (!a[name]) return;
    const verified = (a.hashes_verified || []).includes(name);
    dl.append(el('dt', null, name), el('dd', null, wholeHash(a[name], name,
      el('span', { class: 'badge ' + (verified ? 'hash-verified' : 'hash-unverifiable') }, verified ? HASH_VERIFIED : HASH_UNVERIFIABLE))));
  }

  function anchorList(claimId) {
    const anchors = state.graph.anchors.filter((a) => a.claim_id === claimId);
    if (anchors.length === 0) return el('p', { class: 'muted' }, 'No anchor.');
    const wrap = el('div', { class: 'value-stack' });
    const order = ['kind', 'origin', 'observation_id', 'apk_sha256', 'dex', 'dex_sha256', 'class', 'method', 'offset',
      'elf', 'elf_sha256', 'arch', 'address', 'function', 'entry', 'id'];
    for (const a of anchors) {
      const dl = el('dl', { class: 'fields anchor' });
      for (const k of order) {
        if (k === 'observation_id') {
          dl.append(el('dt', null, k), el('dd', null, link(a[k], () => select('observation', a[k]))));
        } else if (k.endsWith('_sha256')) {
          hashField(dl, k, a);
        } else if (k === 'id') {
          idField(dl, 'anchor id', a[k]);
        } else {
          field(dl, k, a[k], k !== 'kind' && k !== 'origin');
        }
      }
      wrap.append(dl);
    }
    return wrap;
  }

  function tripleList(claimId) {
    const ts = state.graph.triples.filter((t) => t.claim_id === claimId);
    if (ts.length === 0) return el('p', { class: 'muted' }, 'No triple.');
    const tb = el('tbody');
    for (const t of ts) tb.append(el('tr', null, el('td', null, rich(t.subject)), el('td', { class: 'cell-predicate' }, rich(t.predicate)), el('td', null, rich(t.object))));
    return el('table', { class: 'small-table' },
      el('thead', null, el('tr', null, el('th', null, 'Subject'), el('th', null, 'Predicate'), el('th', null, 'Object'))), tb);
  }

  function showClaim(id) {
    const c = state.claims.get(id);
    if (!c) return;
    const dl = el('dl', { class: 'fields' });
    idField(dl, 'id', c.id);
    dl.append(el('dt', null, 'kind'), el('dd', null, el('span', { class: 'kind-pill kind-' + c.kind }, c.kind)));
    field(dl, 'confidence', c.confidence || '(not assessed)');
    field(dl, 'status', c.status);
    dl.append(el('dt', null, 'created_at'), el('dd', null, dateEl(c.created_at)));
    if (c.retracted_by) dl.append(el('dt', null, 'retracted_by'), el('dd', null, link(c.retracted_by, () => select('claim', c.retracted_by))));

    const text = el('p', { class: 'claim-text' + (c.status === 'retracted' ? ' struck' : '') }, c.text);

    const supports = el('ul', { class: 'cited' });
    for (const oid of c.supports) {
      const o = state.observations.get(oid);
      const pending = el('span', { class: 'muted small' }, 'integrity…');
      const li = el('li', null, link(oid, () => select('observation', oid)), ' ', pending);
      if (o) li.append(el('div', null, el('strong', null, o.tool)), el('pre', { class: 'argv' }, o.argv.join(' ')));
      supports.append(li);
      observationDetail(oid).then((d) => pending.replaceWith(badge(d.integrity)))
        .catch((err) => { pending.textContent = err.message; });
    }

    const derives = el('ul', { class: 'cited' });
    for (const did of c.derives_from) {
      const p = state.claims.get(did);
      derives.append(el('li', null, link(did, () => select('claim', did)), p ? el('div', { class: 'small' }, p.text) : null));
    }

    $('detail').replaceChildren(
      el('h3', null, 'Claim'), dl, text,
      el('h4', null, c.kind === 'retraction' ? 'Retracts' : 'Derives from'), c.derives_from.length ? derives : el('p', { class: 'muted' }, 'Nothing.'),
      el('h4', null, 'Supports'), c.supports.length ? supports : el('p', { class: 'muted' }, 'No observation.'),
      el('h4', null, 'Anchors'), anchorList(c.id),
      el('h4', null, 'Triples'), tripleList(c.id));
  }

  async function showObservation(id) {
    const box = $('detail');
    box.replaceChildren(el('h3', null, 'Observation'), el('p', { class: 'muted' }, 'Loading…'));
    let d;
    try {
      d = await observationDetail(id);
    } catch (err) {
      if (state.selected && state.selected.id === id) box.replaceChildren(el('h3', null, 'Observation'), el('p', { class: 'error' }, err.message));
      return;
    }
    if (!state.selected || state.selected.id !== id) return;
    const o = d.observation;
    const dl = el('dl', { class: 'fields' });
    dl.append(el('dt', null, 'integrity'), el('dd', null, badge(d.integrity)));
    idField(dl, 'id', o.id);
    field(dl, 'tool', o.tool);
    field(dl, 'job_id', o.job_id, true);
    if (o.created_at) dl.append(el('dt', null, 'created_at'), el('dd', null, dateEl(o.created_at)));
    field(dl, 'drakkar_version', o.drakkar_version);
    field(dl, 'server_version', o.server_version);
    field(dl, 'exit_code', o.exit_code);
    field(dl, 'complete', o.complete);
    field(dl, 'timed_out', o.timed_out);
    field(dl, 'cancelled', o.cancelled);
    field(dl, 'out_dir', o.out_dir, true);
    field(dl, 'report_path', o.report_path, true);
    hashValue(dl, 'report_sha256', o.report_sha256);
    field(dl, 'envelope_path', d.envelope_path, true);
    hashValue(dl, 'envelope_sha256', o.envelope_sha256);
    if (d.integrity === 'mismatch') hashValue(dl, 'envelope_sha256 now', d.envelope_sha256_now);

    const inputs = el('ul', { class: 'cited' });
    for (const i of o.inputs) inputs.append(el('li', null, el('div', { class: 'mono' }, i.path), wholeHash(i.sha256, 'sha256')));

    const parts = [el('h3', null, 'Observation'), dl,
      el('h4', null, 'argv'), el('pre', { class: 'argv' }, o.argv.join('\n')),
      el('h4', null, 'Inputs'), o.inputs.length ? inputs : el('p', { class: 'muted' }, 'No file input outside out_dir.')];

    if (d.note) parts.push(el('p', { class: 'muted' }, d.note));
    const env = d.envelope;
    if (env) {
      parts.push(el('h4', null, 'Envelope: drakkar'), el('pre', null, JSON.stringify(env.drakkar, null, 2)));
      if (env.report_path) parts.push(el('h4', null, 'Envelope: report_path'), el('p', { class: 'mono' }, env.report_path));
      const notes = el('ul', { class: 'cited' });
      for (const n of env.notes || []) notes.append(el('li', null, rich(n)));
      parts.push(el('h4', null, 'Envelope: notes'), (env.notes || []).length ? notes : el('p', { class: 'muted' }, 'No note.'));
      const st = env.stderr || {};
      parts.push(el('h4', null, 'Envelope: stderr'),
        el('p', { class: 'small' }, `ok ${st.ok || 0} · failed ${st.failed || 0} · panicked ${st.panicked || 0} · warned ${st.warned || 0}${st.truncated ? ' · truncated' : ''}`),
        el('pre', { class: 'stderr' }, st.text || ''));
    } else if (d.integrity === 'missing') {
      parts.push(el('p', { class: 'error' }, 'envelope.json is no longer in out_dir.'));
    }
    box.replaceChildren(...parts);
  }

  // ---- triples ----

  function renderTriples() {
    const tbody = $('triples').querySelector('tbody');
    const q = $('triple-filter').value.trim().toLowerCase();
    const all = state.graph ? state.graph.triples : [];
    const rows = [];
    let shown = 0;
    for (const t of all) {
      const hay = (t.subject + '\u0000' + t.predicate + '\u0000' + t.object).toLowerCase();
      if (q && !hay.includes(q)) continue;
      shown++;
      const c = state.claims.get(t.claim_id);
      const cls = [];
      if (c && c.status === 'retracted') cls.push('struck');
      if (state.fresh.has(t.id) || state.fresh.has(t.claim_id)) cls.push('fresh');
      if (state.selected && state.selected.id === t.claim_id) cls.push('selected');
      const claimCell = el('button', { type: 'button', class: 'claim-link', title: c ? c.text : t.claim_id,
        onclick: () => select('claim', t.claim_id) },
      c ? el('span', { class: 'kind-pill kind-' + c.kind }, c.kind) : null,
      el('span', { class: 'claim-snippet' }, c ? c.text : t.claim_id));
      rows.push(el('tr', { class: cls.join(' '), 'data-claim': t.claim_id },
        el('td', null, rich(t.subject)),
        el('td', { class: 'cell-predicate' }, rich(t.predicate)),
        el('td', null, rich(t.object)),
        el('td', { class: 'cell-claim' }, claimCell)));
    }
    if (rows.length === 0) {
      rows.push(el('tr', null, el('td', { colspan: '4', class: 'muted' }, all.length ? 'No triple matches the filter.' : 'No triple in this session.')));
    }
    tbody.replaceChildren(...rows);
    $('triples-count').textContent = q ? `${shown} of ${all.length}` : `${all.length} triples`;
  }

  // ---- tabs and panes ----

  function showTab(name) {
    if (!TABS.includes(name)) name = 'graph';
    for (const b of document.querySelectorAll('.tabs button')) b.setAttribute('aria-selected', String(b.dataset.tab === name));
    for (const t of TABS) $('tab-' + t).hidden = t !== name;
    $('replay-bar').hidden = name !== 'graph' && name !== 'timeline';
    save('tab', name);
    if (name === 'graph' && !state.view) fitView();
    if (name === 'timeline') renderTimeline();
  }

  function setDetailCollapsed(collapsed) {
    $('layout').classList.toggle('detail-collapsed', collapsed);
    $('toggle-detail').setAttribute('aria-pressed', String(!collapsed));
    save('detailCollapsed', collapsed ? '1' : '0');
  }

  function setSessionsWidth(px) {
    const w = Math.round(Math.min(SESSIONS_MAX, Math.max(SESSIONS_MIN, px)));
    // CSSOM, not a style attribute: the CSP allows it.
    $('layout').style.setProperty('--sessions-w', w + 'px');
    return w;
  }

  function setupResizer() {
    const handle = $('resizer');
    let width = setSessionsWidth(Number(load('sessionsWidth', SESSIONS_DEFAULT)) || SESSIONS_DEFAULT);
    let dragging = null;
    handle.addEventListener('pointerdown', (ev) => {
      if (ev.button !== 0) return;
      dragging = { id: ev.pointerId, sx: ev.clientX, w: width };
      handle.setPointerCapture(ev.pointerId);
      handle.classList.add('dragging');
      ev.preventDefault();
    });
    handle.addEventListener('pointermove', (ev) => {
      if (!dragging || ev.pointerId !== dragging.id) return;
      width = setSessionsWidth(dragging.w + ev.clientX - dragging.sx);
    });
    const end = (ev) => {
      if (!dragging || ev.pointerId !== dragging.id) return;
      dragging = null;
      handle.classList.remove('dragging');
      save('sessionsWidth', width);
    };
    handle.addEventListener('pointerup', end);
    handle.addEventListener('pointercancel', end);
    handle.addEventListener('dblclick', () => { width = setSessionsWidth(SESSIONS_DEFAULT); save('sessionsWidth', width); });
    handle.addEventListener('keydown', (ev) => {
      const d = ev.key === 'ArrowLeft' ? -16 : ev.key === 'ArrowRight' ? 16 : 0;
      if (!d) return;
      ev.preventDefault();
      width = setSessionsWidth(width + d);
      save('sessionsWidth', width);
    });
  }

  // ---- refresh ----

  function markUpdated() {
    const s = $('live-state');
    if (state.replay) {
      if (state.live) {
        s.textContent = 'Live paused (replay)';
        s.className = 'small muted';
      }
      return;
    }
    s.textContent = (state.live ? 'Live · updated ' : 'Updated ') + clock(new Date());
    s.className = 'small muted' + (state.live ? ' on' : '');
  }

  // force: reload the selected session's graph even if its counts did not change.
  async function poll(force) {
    const list = (await getJSON('/api/sessions')) || [];
    const before = state.sessionId ? countsOf(state.sessionId) : null;
    state.sessions = list;
    const sig = sessionsSignature(list);
    const listChanged = sig !== state.sessionsSig;
    state.sessionsSig = sig;
    if (state.sessionId && !list.some((s) => s.id === state.sessionId)) {
      const empty = { observations: [], claims: [], edges: [], anchors: [], triples: [] };
      state.sessionId = null;
      indexGraph(empty);
      state.graph = null;
      state.selected = null;
      state.checkSel = null;
      indexCheck(null);
      renderGraph(empty);
      renderTimeline();
      renderTriples();
      renderChecks();
      renderReplayBar();
      $('detail').replaceChildren(el('p', { class: 'muted' }, 'Click a node.'));
    }
    if (listChanged) {
      renderSessions();
      renderSessionHead();
    }
    if (state.sessionId && (force || countsOf(state.sessionId) !== before)) await loadGraph(true);
  }

  function refresh() {
    return serial(async () => {
      setStatus('Loading…');
      state.details.clear();
      state.sessionsSig = null;
      await poll(true);
      const sel = state.selected;
      if (sel && sel.type === 'observation') {
        const top = $('detail-pane').scrollTop;
        await showObservation(sel.id);
        $('detail-pane').scrollTop = top;
      }
      setStatus('');
      markUpdated();
    }).catch((err) => setStatus(err.message, true));
  }

  let delay = POLL_MS;
  let timer = null;
  let ticking = false;

  function schedule(ms) {
    clearTimeout(timer);
    timer = state.live ? setTimeout(tick, ms) : null;
  }

  // Polls while Live is on, the tab is visible and no replay runs; backs off on errors.
  async function tick() {
    timer = null;
    if (!state.live || document.hidden || ticking || state.replay) return;
    ticking = true;
    try {
      await serial(() => (state.replay ? null : poll(false)));
      if (delay !== POLL_MS) setStatus('');
      delay = POLL_MS;
      markUpdated();
    } catch (err) {
      delay = Math.min(POLL_MAX_MS, delay * 2);
      setStatus(`${err.message} — retrying in ${Math.round(delay / 1000)} s`, true);
      $('live-state').className = 'small muted on failing';
    } finally {
      ticking = false;
    }
    schedule(delay);
  }

  function setLive(on) {
    state.live = on;
    $('live').checked = on;
    save('live', on ? '1' : '0');
    delay = POLL_MS;
    if (on) {
      tick();
    } else {
      schedule(0);
      const s = $('live-state');
      s.textContent = 'Paused';
      s.className = 'small muted';
    }
    if (state.replay) {
      markUpdated();
      renderReplayBar();
    }
  }

  // ---- wiring ----

  for (const b of document.querySelectorAll('.tabs button')) b.addEventListener('click', () => showTab(b.dataset.tab));
  $('triple-filter').addEventListener('input', renderTriples);
  $('run-check').addEventListener('click', runCheck);
  // R runs the check from the Checks tab; Escape is left to the replay.
  document.addEventListener('keydown', (ev) => {
    if ((ev.key !== 'r' && ev.key !== 'R') || ev.altKey || ev.ctrlKey || ev.metaKey || $('tab-checks').hidden) return;
    const t = ev.target instanceof Element ? ev.target : null;
    if (t && t.closest('input, select, textarea, [contenteditable]')) return;
    ev.preventDefault();
    runCheck();
  });
  $('refresh').addEventListener('click', refresh);
  $('live').addEventListener('change', (ev) => setLive(ev.target.checked));
  $('toggle-detail').addEventListener('click', () => setDetailCollapsed(!$('layout').classList.contains('detail-collapsed')));
  document.addEventListener('visibilitychange', () => { if (!document.hidden && state.live && !timer) tick(); });

  setupGraphPanZoom();
  setupTimelinePanZoom();
  setupHover($('graph'));
  setupHover($('timeline'));
  setupReplay();
  setupResizer();
  if (window.ResizeObserver) new ResizeObserver(requestTimeline).observe($('timeline-wrap'));
  setDetailCollapsed(load('detailCollapsed', '0') === '1');
  state.live = load('live', '1') !== '0';
  $('live').checked = state.live;
  renderChecks();
  showTab(load('tab', 'graph'));

  refresh().then(() => { if (state.live) schedule(POLL_MS); });
})();
