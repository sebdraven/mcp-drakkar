'use strict';

// Every string shown here comes from Muninn or from Drakkar's output on a
// sample, so it is only ever inserted as text, never as markup.
(function () {
  const SVGNS = 'http://www.w3.org/2000/svg';
  const NODE_W = 200;
  const NODE_H = 46;
  const GAP_X = 28;
  const GAP_Y = 90;
  const MARGIN = 30;

  const state = {
    sessions: [],
    sessionId: null,
    graph: null,
    claims: new Map(),
    observations: new Map(),
    details: new Map(),
    selected: null,
  };

  const $ = (id) => document.getElementById(id);

  function el(tag, attrs, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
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
  }

  async function getJSON(url) {
    const r = await fetch(url, { headers: { Accept: 'application/json' }, cache: 'no-store' });
    let body = null;
    try { body = await r.json(); } catch (_) { body = null; }
    if (!r.ok) throw new Error((body && body.error) || (r.status + ' ' + r.statusText));
    return body;
  }

  function short(text, n) {
    const t = String(text || '').replace(/\s+/g, ' ').trim();
    return t.length <= n ? t : t.slice(0, n - 1) + '…';
  }

  // ---- sessions ----

  async function loadSessions() {
    state.sessions = (await getJSON('/api/sessions')) || [];
    const ul = $('sessions');
    ul.replaceChildren();
    if (state.sessions.length === 0) {
      ul.append(el('li', { class: 'muted' }, 'No session in this Muninn database yet.'));
      return;
    }
    for (const s of state.sessions.slice().reverse()) {
      const c = s.counts || {};
      const li = el('li', { class: s.id === state.sessionId ? 'current' : '' },
        el('button', { type: 'button', onclick: () => selectSession(s.id).catch((err) => setStatus(err.message, true)) },
          el('span', { class: 'title' }, s.title),
          el('span', { class: 'mono small' }, s.id),
          el('span', { class: 'small muted' }, s.created_at + (s.closed_at ? ' → ' + s.closed_at : ' (active)')),
          el('span', { class: 'small' }, `${c.observations || 0} obs · ${c.claims || 0} claims · ${c.anchors || 0} anchors · ${c.triples || 0} triples`)));
      ul.append(li);
    }
  }

  async function selectSession(id) {
    state.sessionId = id;
    state.selected = null;
    state.details.clear();
    for (const li of $('sessions').children) li.classList.remove('current');
    await refreshSession();
    await loadSessions();
  }

  async function refreshSession() {
    if (!state.sessionId) return;
    const g = await getJSON('/api/sessions/' + encodeURIComponent(state.sessionId) + '/graph');
    state.graph = g;
    state.claims = new Map(g.claims.map((c) => [c.id, c]));
    state.observations = new Map(g.observations.map((o) => [o.id, o]));
    const s = state.sessions.find((x) => x.id === state.sessionId);
    $('session-title').textContent = s ? s.title : state.sessionId;
    $('session-meta').textContent = state.sessionId;
    renderGraph(g);
    renderTriples();
    if (state.selected) select(state.selected.type, state.selected.id);
    else $('detail').replaceChildren(el('p', { class: 'muted' }, 'Click a node.'));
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
    if (g.observations.length === 0 && g.claims.length === 0) {
      svg.setAttribute('width', 0);
      svg.setAttribute('height', 0);
      $('detail').replaceChildren(el('p', { class: 'muted' }, 'This session is empty.'));
      return;
    }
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

    const widest = Math.max(...rows.map((r) => r.length));
    const width = MARGIN * 2 + widest * NODE_W + (widest - 1) * GAP_X;
    const height = MARGIN * 2 + rows.length * NODE_H + (rows.length - 1) * GAP_Y;
    svg.setAttribute('width', width);
    svg.setAttribute('height', height);
    svg.setAttribute('viewBox', `0 0 ${width} ${height}`);

    const defs = svgEl('defs');
    for (const t of ['supports', 'derives', 'retracts']) {
      const m = svgEl('marker', { id: 'arrow-' + t, viewBox: '0 0 10 10', refX: 10, refY: 5, markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' });
      m.append(svgEl('path', { d: 'M0,0 L10,5 L0,10 z', class: 'arrow arrow-' + t }));
      defs.append(m);
    }
    svg.append(defs);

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
      p.append(svgEl('title'));
      p.firstChild.textContent = e.type;
      edgeLayer.append(p);
    }
    svg.append(edgeLayer);

    const nodeLayer = svgEl('g', { class: 'nodes' });
    for (const { x, y, n } of box.values()) {
      const cls = ['node', n.type === 'observation' ? 'node-observation' : 'kind-' + n.data.kind];
      if (n.type === 'claim' && n.data.status === 'retracted') cls.push('retracted');
      const gEl = svgEl('g', { class: cls.join(' '), transform: `translate(${x},${y})`, tabindex: 0, 'data-id': n.id });
      gEl.append(svgEl('rect', { width: NODE_W, height: NODE_H, rx: 6, ry: 6 }));
      const line1 = svgEl('text', { x: 8, y: 18, class: 'label' });
      const line2 = svgEl('text', { x: 8, y: 36, class: 'sublabel' });
      if (n.type === 'observation') {
        line1.textContent = short(n.data.tool, 30);
        line2.textContent = (n.data.complete ? 'complete' : 'partial') + ' · exit ' + n.data.exit_code;
      } else {
        line1.textContent = short(n.data.text, 30);
        line2.textContent = n.data.kind + (n.data.confidence ? ' · ' + n.data.confidence : '') + (n.data.status === 'retracted' ? ' · retracted' : '');
      }
      gEl.append(line1, line2);
      if (n.type === 'claim' && n.data.status === 'retracted') {
        gEl.append(svgEl('line', { x1: 6, y1: 14, x2: NODE_W - 6, y2: 14, class: 'strike' }));
      }
      const t = svgEl('title');
      t.textContent = n.type === 'observation' ? n.data.tool + ' ' + n.id : n.data.text;
      gEl.append(t);
      const go = () => select(n.type, n.id);
      gEl.addEventListener('click', go);
      gEl.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); go(); } });
      nodeLayer.append(gEl);
    }
    svg.append(nodeLayer);
  }

  function highlight(id) {
    for (const n of $('graph').querySelectorAll('.node')) n.classList.toggle('selected', n.getAttribute('data-id') === id);
  }

  // ---- details ----

  function select(type, id) {
    state.selected = { type, id };
    highlight(id);
    if (type === 'claim') showClaim(id);
    else showObservation(id);
  }

  async function observationDetail(id) {
    if (!state.details.has(id)) state.details.set(id, getJSON('/api/observations/' + encodeURIComponent(id)));
    return state.details.get(id);
  }

  function field(dl, name, value, mono) {
    if (value === undefined || value === null || value === '') return;
    dl.append(el('dt', null, name), el('dd', mono ? { class: 'mono' } : null, String(value)));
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
    dl.append(el('dt', null, name), el('dd', null,
      el('div', { class: 'mono' }, a[name]),
      el('span', { class: 'badge ' + (verified ? 'hash-verified' : 'hash-unverifiable') }, verified ? HASH_VERIFIED : HASH_UNVERIFIABLE)));
  }

  function anchorList(claimId) {
    const anchors = state.graph.anchors.filter((a) => a.claim_id === claimId);
    if (anchors.length === 0) return el('p', { class: 'muted' }, 'No anchor.');
    const wrap = el('div');
    const order = ['kind', 'origin', 'observation_id', 'apk_sha256', 'dex', 'dex_sha256', 'class', 'method', 'offset',
      'elf', 'elf_sha256', 'arch', 'address', 'function', 'entry', 'id'];
    for (const a of anchors) {
      const dl = el('dl', { class: 'fields anchor' });
      for (const k of order) {
        if (k === 'observation_id') {
          dl.append(el('dt', null, k), el('dd', null, link(a[k], () => select('observation', a[k]))));
        } else if (k.endsWith('_sha256')) {
          hashField(dl, k, a);
        } else {
          field(dl, k, a[k], true);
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
    for (const t of ts) tb.append(el('tr', null, el('td', null, t.subject), el('td', null, t.predicate), el('td', null, t.object)));
    return el('table', { class: 'small-table' }, el('thead', null, el('tr', null, el('th', null, 'Subject'), el('th', null, 'Predicate'), el('th', null, 'Object'))), tb);
  }

  function showClaim(id) {
    const c = state.claims.get(id);
    if (!c) return;
    const box = $('detail');
    const dl = el('dl', { class: 'fields' });
    field(dl, 'id', c.id, true);
    field(dl, 'kind', c.kind);
    field(dl, 'confidence', c.confidence || '(not assessed)');
    field(dl, 'status', c.status);
    field(dl, 'created_at', c.created_at, true);
    if (c.retracted_by) dl.append(el('dt', null, 'retracted_by'), el('dd', null, link(c.retracted_by, () => select('claim', c.retracted_by))));

    const text = el('p', { class: 'claim-text' + (c.status === 'retracted' ? ' struck' : '') }, c.text);

    const supports = el('ul', { class: 'cited' });
    for (const oid of c.supports) {
      const o = state.observations.get(oid);
      const li = el('li', null, link(oid, () => select('observation', oid)), ' ', el('span', { class: 'pending muted' }, 'integrity…'));
      if (o) li.append(el('div', null, el('strong', null, o.tool)), el('pre', { class: 'argv' }, o.argv.join(' ')));
      supports.append(li);
      observationDetail(oid).then((d) => li.querySelector('.pending').replaceWith(badge(d.integrity)))
        .catch((err) => { li.querySelector('.pending').textContent = err.message; });
    }

    const derives = el('ul', { class: 'cited' });
    for (const did of c.derives_from) {
      const p = state.claims.get(did);
      derives.append(el('li', null, link(did, () => select('claim', did)), ' ', p ? short(p.text, 80) : ''));
    }

    box.replaceChildren(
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
      box.replaceChildren(el('h3', null, 'Observation'), el('p', { class: 'error' }, err.message));
      return;
    }
    if (!state.selected || state.selected.id !== id) return;
    const o = d.observation;
    const dl = el('dl', { class: 'fields' });
    dl.append(el('dt', null, 'integrity'), el('dd', null, badge(d.integrity)));
    field(dl, 'id', o.id, true);
    field(dl, 'tool', o.tool);
    field(dl, 'job_id', o.job_id, true);
    field(dl, 'created_at', o.created_at, true);
    field(dl, 'drakkar_version', o.drakkar_version);
    field(dl, 'server_version', o.server_version);
    field(dl, 'exit_code', o.exit_code);
    field(dl, 'complete', o.complete);
    field(dl, 'timed_out', o.timed_out);
    field(dl, 'cancelled', o.cancelled);
    field(dl, 'out_dir', o.out_dir, true);
    field(dl, 'report_path', o.report_path, true);
    field(dl, 'report_sha256', o.report_sha256, true);
    field(dl, 'envelope_path', d.envelope_path, true);
    field(dl, 'envelope_sha256', o.envelope_sha256, true);
    if (d.integrity === 'mismatch') field(dl, 'envelope_sha256 now', d.envelope_sha256_now, true);

    const inputs = el('ul', { class: 'cited' });
    for (const i of o.inputs) inputs.append(el('li', null, el('div', { class: 'mono' }, i.path), el('div', { class: 'mono small' }, i.sha256)));

    const parts = [el('h3', null, 'Observation'), dl,
      el('h4', null, 'argv'), el('pre', { class: 'argv' }, o.argv.join('\n')),
      el('h4', null, 'Inputs'), o.inputs.length ? inputs : el('p', { class: 'muted' }, 'No file input outside out_dir.')];

    if (d.note) parts.push(el('p', { class: 'muted' }, d.note));
    const env = d.envelope;
    if (env) {
      parts.push(el('h4', null, 'Envelope: drakkar'), el('pre', null, JSON.stringify(env.drakkar, null, 2)));
      if (env.report_path) parts.push(el('h4', null, 'Envelope: report_path'), el('p', { class: 'mono' }, env.report_path));
      const notes = el('ul');
      for (const n of env.notes || []) notes.append(el('li', null, n));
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
    tbody.replaceChildren();
    if (!state.graph) return;
    for (const t of state.graph.triples) {
      const hay = (t.subject + '\u0000' + t.predicate + '\u0000' + t.object).toLowerCase();
      if (q && !hay.includes(q)) continue;
      const c = state.claims.get(t.claim_id);
      tbody.append(el('tr', { class: c && c.status === 'retracted' ? 'struck' : '' },
        el('td', null, t.subject), el('td', null, t.predicate), el('td', null, t.object),
        el('td', null, link(short(c ? c.text : t.claim_id, 50), () => { showTab('graph'); select('claim', t.claim_id); }))));
    }
  }

  // ---- tabs ----

  function showTab(name) {
    for (const b of document.querySelectorAll('.tabs button')) b.setAttribute('aria-selected', String(b.dataset.tab === name));
    for (const t of ['graph', 'triples', 'legend']) $('tab-' + t).hidden = t !== name;
  }

  async function refresh() {
    setStatus('Loading…');
    try {
      state.details.clear();
      await loadSessions();
      if (state.sessionId && !state.sessions.some((s) => s.id === state.sessionId)) state.sessionId = null;
      await refreshSession();
      setStatus('Loaded ' + new Date().toLocaleTimeString());
    } catch (err) {
      setStatus(err.message, true);
    }
  }

  for (const b of document.querySelectorAll('.tabs button')) b.addEventListener('click', () => showTab(b.dataset.tab));
  $('triple-filter').addEventListener('input', renderTriples);
  $('refresh').addEventListener('click', refresh);
  refresh();
})();
