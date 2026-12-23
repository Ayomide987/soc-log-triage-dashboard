'use strict';
/**
 * SOC Log Triage Dashboard — Lab project, synthetic data only.
 * Node.js built-ins only: no dependencies, no CDN, runs anywhere Node runs.
 */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { parseLogText } = require('./lib/parser');
const { detectAll, RULES } = require('./lib/rules');
const { TriageStore, computeMetrics } = require('./lib/triage');

const ROOT = __dirname;
const DATA_FILE = process.env.SOC_DATA_FILE || path.join(ROOT, 'data', 'sample-logs.jsonl');
const STATE_FILE = process.env.SOC_STATE_FILE || path.join(ROOT, 'data', 'triage-state.json');
const PORT = Number(process.env.PORT || 4173);

function loadAlerts() {
  const text = fs.readFileSync(DATA_FILE, 'utf8');
  const { events, rejected } = parseLogText(text);
  const store = new TriageStore(STATE_FILE);
  const alerts = detectAll(events).map(a => store.decorate(a));
  return { events, rejected, alerts, store };
}

let cache = loadAlerts();

function sendJson(res, code, body) {
  const data = JSON.stringify(body);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(data) });
  res.end(data);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', c => { raw += c; if (raw.length > 64 * 1024) req.destroy(); });
    req.on('end', () => {
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch { reject(new Error('Invalid JSON body')); }
    });
    req.on('error', reject);
  });
}

const STATIC = {
  '/': ['public/index.html', 'text/html; charset=utf-8'],
  '/index.html': ['public/index.html', 'text/html; charset=utf-8'],
  '/styles.css': ['public/styles.css', 'text/css; charset=utf-8'],
  '/app.js': ['public/app.js', 'text/javascript; charset=utf-8'],
};

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (STATIC[url.pathname] && req.method === 'GET') {
      const [file, type] = STATIC[url.pathname];
      const body = fs.readFileSync(path.join(ROOT, file));
      res.writeHead(200, { 'Content-Type': type, 'Content-Length': body.length });
      return res.end(body);
    }

    if (url.pathname === '/api/health') {
      return sendJson(res, 200, { ok: true, synthetic: true, events: cache.events.length,
        rejectedLines: cache.rejected, alerts: cache.alerts.length, rules: RULES.length });
    }
    if (url.pathname === '/api/rules') {
      return sendJson(res, 200, RULES.map(({ id, name, severity, mitre, description }) =>
        ({ id, name, severity, mitre, description })));
    }
    if (url.pathname === '/api/metrics') {
      return sendJson(res, 200, { synthetic: true, totalEvents: cache.events.length,
        ...computeMetrics(cache.alerts) });
    }
    if (url.pathname === '/api/alerts' && req.method === 'GET') {
      const { severity, status, rule } = Object.fromEntries(url.searchParams);
      let list = cache.alerts;
      if (severity) list = list.filter(a => a.severity === severity);
      if (status) list = list.filter(a => a.status === status);
      if (rule) list = list.filter(a => a.ruleId === rule);
      // Queue view: evidence stays in the detail endpoint to keep payloads small
      return sendJson(res, 200, list.map(({ evidence, ...rest }) =>
        ({ ...rest, evidenceCount: evidence.length })));
    }
    const detail = url.pathname.match(/^\/api\/alerts\/(.+)$/);
    if (detail) {
      const id = decodeURIComponent(detail[1]);
      const alert = cache.alerts.find(a => a.id === id);
      if (!alert) return sendJson(res, 404, { error: 'Alert not found' });
      if (req.method === 'GET') return sendJson(res, 200, alert);
      if (req.method === 'PATCH') {
        const body = await readBody(req);
        if (body.status) cache.store.setStatus(id, body.status, body.author || 'analyst');
        if (body.note) cache.store.addNote(id, body.note, body.author || 'analyst');
        cache.alerts = cache.alerts.map(a => a.id === id ? cache.store.decorate(
          { ...a, status: undefined, notes: undefined, history: undefined }) : a);
        return sendJson(res, 200, cache.alerts.find(a => a.id === id));
      }
    }
    if (url.pathname === '/api/reload' && req.method === 'POST') {
      cache = loadAlerts();
      return sendJson(res, 200, { ok: true, events: cache.events.length, alerts: cache.alerts.length });
    }
    return sendJson(res, 404, { error: 'Not found' });
  } catch (err) {
    const code = /Invalid transition|Unknown status|required/.test(err.message) ? 400 : 500;
    return sendJson(res, code, { error: err.message });
  }
});

if (require.main === module) {
  server.listen(PORT, () => {
    console.log(`SOC Log Triage Dashboard (synthetic data) at http://localhost:${PORT}`);
    console.log(`${cache.events.length} events, ${cache.alerts.length} alerts, ${RULES.length} rules`);
  });
}
module.exports = { server, loadAlerts };
