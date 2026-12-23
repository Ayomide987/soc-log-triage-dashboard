'use strict';
const $ = id => document.getElementById(id);
let selectedId = null;

const esc = s => String(s ?? '').replace(/[&<>"']/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtMs = ms => ms == null ? '—' : ms < 60000 ? `${Math.round(ms / 1000)}s`
  : ms < 3600000 ? `${Math.round(ms / 60000)}m` : `${(ms / 3600000).toFixed(1)}h`;

async function api(path, opts) {
  const r = await fetch(path, opts);
  const body = await r.json();
  if (!r.ok) throw new Error(body.error || `HTTP ${r.status}`);
  return body;
}

async function loadMetrics() {
  const m = await api('/api/metrics');
  const sev = m.bySeverity || {};
  $('metrics').innerHTML = [
    [m.totalEvents.toLocaleString(), 'synthetic events (7 days)'],
    [m.totalAlerts, 'alerts generated'],
    [sev.critical || 0, 'critical'],
    [sev.high || 0, 'high'],
    [m.openAlerts, 'open alerts'],
    [fmtMs(m.meanTimeToResolveMs), 'mean time to resolve (triage)'],
    [(m.topSourceIps[0] || {}).key || '—', 'top source IP'],
  ].map(([v, l]) => `<div class="metric"><strong>${esc(v)}</strong><span>${esc(l)}</span></div>`).join('');
}

async function loadRules() {
  const rules = await api('/api/rules');
  $('f-rule').innerHTML = '<option value="">All rules</option>' +
    rules.map(r => `<option value="${esc(r.id)}">${esc(r.name)}</option>`).join('');
}

async function loadAlerts() {
  const q = new URLSearchParams();
  if ($('f-severity').value) q.set('severity', $('f-severity').value);
  if ($('f-status').value) q.set('status', $('f-status').value);
  if ($('f-rule').value) q.set('rule', $('f-rule').value);
  const alerts = await api(`/api/alerts?${q}`);
  $('queue-count').textContent = `${alerts.length} alert(s)`;
  $('alerts').innerHTML = alerts.length ? alerts.map(a => `
    <button class="alert ${a.id === selectedId ? 'selected' : ''}" data-id="${esc(a.id)}">
      <span class="row"><span class="sev ${esc(a.severity)}">${esc(a.severity)}</span>
      <strong>${esc(a.ruleName)}</strong><span class="status">${esc(a.status)}</span></span>
      <span class="summary">${esc(a.summary)}</span>
      <span class="status">${esc(a.mitre.id)} ${esc(a.mitre.name)} · ${a.evidenceCount} evidence events · ${esc(a.firstSeen)}</span>
    </button>`).join('')
    : '<p class="muted">No alerts match these filters.</p>';
  document.querySelectorAll('.alert').forEach(el =>
    el.addEventListener('click', () => showDetail(el.dataset.id)));
}

async function showDetail(id) {
  selectedId = id;
  const a = await api(`/api/alerts/${encodeURIComponent(id)}`);
  const next = {
    'new': ['investigating', 'escalated', 'closed-benign', 'closed-confirmed'],
    'investigating': ['escalated', 'closed-benign', 'closed-confirmed'],
    'escalated': ['investigating', 'closed-benign', 'closed-confirmed'],
    'closed-benign': ['investigating'], 'closed-confirmed': ['investigating'],
  }[a.status] || [];
  $('detail').innerHTML = `
    <div class="row"><span class="sev ${esc(a.severity)}">${esc(a.severity)}</span>
      <strong>${esc(a.ruleName)}</strong></div>
    <p>${esc(a.summary)}</p>
    <p class="muted">MITRE ATT&amp;CK ${esc(a.mitre.id)} — ${esc(a.mitre.name)}<br>
    Source IP: ${esc(a.sourceIp || '—')} · User: ${esc(a.user || '—')}<br>
    First seen ${esc(a.firstSeen)} · Last seen ${esc(a.lastSeen)} · Status <strong>${esc(a.status)}</strong></p>
    <h3>Evidence timeline (${a.evidence.length})</h3>
    <ul class="timeline">${a.evidence.map(e => `<li><code>${esc(e.ts)}</code>
      ${esc(e.type)} ${esc(e.action)} ${e.success ? '✓' : '✗'}
      ${e.user ? `user=${esc(e.user)}` : ''} ip=${esc(e.ip)}${e.country ? ` (${esc(e.country)})` : ''}
      ${e.path ? `<br><code>${esc(e.method || '')} ${esc(e.path)}</code> → ${esc(e.status)}` : ''}</li>`).join('')}</ul>
    <h3>Analyst notes</h3>
    ${a.notes.length ? `<ul class="timeline">${a.notes.map(n =>
      `<li><code>${esc(n.at)}</code> ${esc(n.by)}: ${esc(n.text)}</li>`).join('')}</ul>`
      : '<p class="muted">No notes yet.</p>'}
    <div class="triage">
      <textarea id="note" rows="3" placeholder="Add an analyst note…"></textarea>
      <div class="row">${next.map(s =>
        `<button data-status="${esc(s)}">${esc(s)}</button>`).join('')}</div>
      <button class="primary" id="save-note">Save note</button>
      <p class="muted" id="triage-msg"></p>
    </div>`;
  const patch = async body => {
    try {
      await api(`/api/alerts/${encodeURIComponent(id)}`, {
        method: 'PATCH', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      await Promise.all([loadMetrics(), loadAlerts()]);
      showDetail(id);
    } catch (err) { $('triage-msg').textContent = err.message; }
  };
  document.querySelectorAll('[data-status]').forEach(b =>
    b.addEventListener('click', () => patch({ status: b.dataset.status, note: $('note').value || undefined })));
  $('save-note').addEventListener('click', () => patch({ note: $('note').value }));
  loadAlerts();
}

['f-severity', 'f-status', 'f-rule'].forEach(id => $(id).addEventListener('change', loadAlerts));
(async () => { await loadRules(); await Promise.all([loadMetrics(), loadAlerts()]); })()
  .catch(err => { $('alerts').innerHTML = `<p class="muted">Failed to load: ${esc(err.message)}</p>`; });
