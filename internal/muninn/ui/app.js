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
  };

  const $ = (id) => document.getElementById(id);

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

  // ---- sessions ----

  function sessionsSignature(list) {
    return JSON.stringify(list.map((s) => [s.id, s.counts, s.closed_at || '']));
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
    return serial(async () => {
      state.sessionId = id;
      state.selected = null;
      state.view = null;
      state.known = { sessionId: null, ids: new Set() };
      renderSessions();
      renderSessionHead();
      $('detail').replaceChildren(el('p', { class: 'muted' }, 'Click a node.'));
      await loadGraph(false);
    }).catch((err) => setStatus(err.message, true));
  }

  // keep: a reload of the session on screen, whose selection, filter and
  // scroll positions stay as they are.
  async function loadGraph(keep) {
    const id = state.sessionId;
    if (!id) return;
    const g = await getJSON('/api/sessions/' + encodeURIComponent(id) + '/graph');
    if (id !== state.sessionId) return;

    const scroll = { triples: $('triples-scroll').scrollTop, detail: $('detail-pane').scrollTop };

    state.graph = g;
    state.claims = new Map(g.claims.map((c) => [c.id, c]));
    state.observations = new Map(g.observations.map((o) => [o.id, o]));

    const ids = new Set([...g.observations.map((o) => o.id), ...g.claims.map((c) => c.id), ...g.triples.map((t) => t.id)]);
    state.fresh = new Set();
    if (state.known.sessionId === id) for (const x of ids) if (!state.known.ids.has(x)) state.fresh.add(x);
    state.known = { sessionId: id, ids };

    renderSessionHead();
    renderGraph(g);
    renderTriples();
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
      $('detail-pane').scrollTop = scroll.detail;
    }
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

    const defs = svgEl('defs');
    for (const t of ['supports', 'derives', 'retracts']) {
      const m = svgEl('marker', { id: 'arrow-' + t, viewBox: '0 0 10 10', refX: 10, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' });
      m.append(svgEl('path', { d: 'M0,0 L10,5 L0,10 z', class: 'arrow arrow-' + t }));
      defs.append(m);
    }

    const box = new Map();
    rows.forEach((row, k) => {
      const rowW = row.length * NODE_W + (row.length - 1) * GAP_X;
      const x0 = (width - rowW) / 2;
      const y = height - MARGIN - NODE_H - k * (NODE_H + GAP_Y);
      row.forEach((n, i) => box.set(n.id, { x: x0 + i * (NODE_W + GAP_X), y, n }));
    });

    const edgeLayer = svgEl('g', { class: 'edges' });
    for (const e of g.edges) {
      const a = box.get(e.from);
      const b = box.get(e.to);
      if (!a || !b) continue;
      const ax = a.x + NODE_W / 2;
      const bx = b.x + NODE_W / 2;
      let ay, by;
      if (a.y < b.y) { ay = a.y + NODE_H; by = b.y; } else if (a.y > b.y) { ay = a.y; by = b.y + NODE_H; } else { ay = a.y + NODE_H; by = b.y + NODE_H; }
      const bend = a.y === b.y ? 40 : (by - ay) / 2;
      const d = a.y === b.y
        ? `M${ax},${ay} C${ax},${ay + bend} ${bx},${by + bend} ${bx},${by}`
        : `M${ax},${ay} C${ax},${ay + bend} ${bx},${by - bend} ${bx},${by}`;
      const p = svgEl('path', { d, class: 'edge edge-' + e.type, 'marker-end': `url(#arrow-${e.type})` });
      const t = svgEl('title');
      t.textContent = e.type;
      p.append(t);
      edgeLayer.append(p);
    }

    const nodeLayer = svgEl('g', { class: 'nodes' });
    for (const { x, y, n } of box.values()) nodeLayer.append(graphNode(n, x, y));

    const vp = svgEl('g', { id: 'viewport' });
    vp.append(edgeLayer, nodeLayer);
    svg.append(defs, vp);
    if (state.view) applyView();
    else fitView();
  }

  function graphNode(n, x, y) {
    const retracted = n.type === 'claim' && n.data.status === 'retracted';
    const cls = ['node', n.type === 'observation' ? 'node-observation' : 'kind-' + n.data.kind];
    if (retracted) cls.push('retracted');
    if (state.fresh.has(n.id)) cls.push('fresh');
    if (state.selected && state.selected.id === n.id) cls.push('selected');
    const gEl = svgEl('g', { class: cls.join(' '), transform: `translate(${x},${y})`, tabindex: 0, 'data-id': n.id });
    gEl.append(svgEl('rect', { width: NODE_W, height: NODE_H, rx: 6, ry: 6 }));

    const inner = NODE_W - 2 * NODE_PAD;
    const label = n.type === 'observation' ? n.data.tool : n.data.text;
    const sub = n.type === 'observation'
      ? (n.data.complete ? 'complete' : 'partial') + ' · exit ' + n.data.exit_code
      : n.data.kind + (n.data.confidence ? ' · ' + n.data.confidence : '') + (retracted ? ' · retracted' : '');

    wrapLines(label, FONT_LABEL, inner, 2).forEach((line, i) => {
      const ty = 20 + i * 17;
      const t = svgEl('text', { x: NODE_PAD, y: ty, class: 'label' });
      t.textContent = line;
      gEl.append(t);
      if (retracted) {
        const w = Math.min(inner, textWidth(line, FONT_LABEL));
        gEl.append(svgEl('line', { x1: NODE_PAD, y1: ty - 4, x2: NODE_PAD + w, y2: ty - 4, class: 'strike' }));
      }
    });
    const s = svgEl('text', { x: NODE_PAD, y: NODE_H - 9, class: 'sublabel' });
    s.textContent = wrapLines(sub, FONT_SUB, inner, 1)[0];
    gEl.append(s);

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

  function setupPanZoom() {
    const svg = $('graph');
    let drag = null;
    let swallowClick = false;

    svg.addEventListener('wheel', (ev) => {
      if (!state.view) return;
      ev.preventDefault();
      const r = svg.getBoundingClientRect();
      const px = ev.clientX - r.left;
      const py = ev.clientY - r.top;
      const v = state.view;
      const step = ev.deltaMode === 1 ? 0.05 : 0.0015;
      const k = Math.min(4, Math.max(0.05, v.k * Math.exp(-ev.deltaY * step)));
      v.x = px - (px - v.x) * (k / v.k);
      v.y = py - (py - v.y) * (k / v.k);
      v.k = k;
      applyView();
    }, { passive: false });

    svg.addEventListener('pointerdown', (ev) => {
      swallowClick = false;
      if (ev.button !== 0 || !state.view) return;
      drag = { id: ev.pointerId, sx: ev.clientX, sy: ev.clientY, x: state.view.x, y: state.view.y, moved: false };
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
      }
      state.view.x = drag.x + dx;
      state.view.y = drag.y + dy;
      applyView();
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

    $('fit').addEventListener('click', fitView);
  }

  function highlight(id) {
    for (const n of $('graph').querySelectorAll('.node')) n.classList.toggle('selected', n.getAttribute('data-id') === id);
    for (const tr of $('triples').querySelectorAll('tbody tr')) tr.classList.toggle('selected', tr.dataset.claim === id);
  }

  // ---- details ----

  function select(type, id) {
    state.selected = { type, id };
    setDetailCollapsed(false);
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
      state.sessionId = null;
      state.graph = null;
      state.selected = null;
      renderGraph({ observations: [], claims: [], edges: [], anchors: [], triples: [] });
      renderTriples();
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
  showTab(load('tab', 'graph'));

  refresh().then(() => { if (state.live) schedule(POLL_MS); });
})();
