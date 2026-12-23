'use strict';
/**
 * Log parser. Accepts three line formats and normalises them into one event
 * shape so detection rules never care where an event came from:
 *   1. JSON lines (the bundled synthetic dataset)
 *   2. key=value auth lines:  2026-01-05T09:14:00+01:00 auth user=ada ip=1.2.3.4 result=failure country=NG action=login
 *   3. Apache/Nginx combined web logs: 1.2.3.4 - ada [05/Jan/2026:09:14:00 +0100] "GET /x HTTP/1.1" 404 123 "-" "curl/8"
 * Unparseable lines return null (counted, never thrown) — a SOC pipeline must
 * survive malformed input.
 */
function parseLine(line) {
  if (!line || !line.trim()) return null;
  const s = line.trim();
  if (s.startsWith('{')) {
    try { return normalise(JSON.parse(s)); } catch { return null; }
  }
  const kv = s.match(/^(\S+)\s+(auth|web)\s+(.*)$/);
  if (kv) {
    const fields = {};
    for (const pair of kv[3].split(/\s+/)) {
      const i = pair.indexOf('=');
      if (i > 0) fields[pair.slice(0, i)] = pair.slice(i + 1);
    }
    return normalise({
      ts: kv[1], type: kv[2], user: fields.user, ip: fields.ip,
      success: fields.result === 'success', action: fields.action || 'login',
      country: fields.country, path: fields.path,
      status: fields.status ? Number(fields.status) : undefined,
    });
  }
  const web = s.match(/^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"(\S+)\s+([^"]*?)\s+HTTP\/[\d.]+"\s+(\d{3})\s+(\d+|-)/);
  if (web) {
    const [, ip, user, when, method, path, status, bytes] = web;
    const ts = parseCombinedDate(when);
    if (!ts) return null;
    return normalise({
      ts, type: 'web', ip, user: user === '-' ? null : user, method, path,
      status: Number(status), bytes: bytes === '-' ? 0 : Number(bytes),
      success: Number(status) < 400, action: 'http_request',
    });
  }
  return null;
}

function parseCombinedDate(when) {
  // 05/Jan/2026:09:14:00 +0100
  const m = when.match(/^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s+([+-]\d{4})$/);
  if (!m) return null;
  const months = { Jan:0,Feb:1,Mar:2,Apr:3,May:4,Jun:5,Jul:6,Aug:7,Sep:8,Oct:9,Nov:10,Dec:11 };
  if (!(m[2] in months)) return null;
  const off = m[7];
  const iso = `${m[3]}-${String(months[m[2]]+1).padStart(2,'0')}-${m[1]}T${m[4]}:${m[5]}:${m[6]}${off.slice(0,3)}:${off.slice(3)}`;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function normalise(e) {
  if (!e || !e.ts || !e.type || !e.ip) return null;
  const t = new Date(e.ts).getTime();
  if (Number.isNaN(t)) return null;
  return {
    id: e.id || null,
    ts: new Date(t).toISOString(),
    time: t,
    type: e.type,
    user: e.user || null,
    ip: e.ip,
    country: e.country || null,
    success: Boolean(e.success),
    action: e.action || (e.type === 'web' ? 'http_request' : 'login'),
    method: e.method || null,
    path: e.path || null,
    status: e.status != null ? Number(e.status) : null,
    bytes: e.bytes != null ? Number(e.bytes) : null,
    userAgent: e.userAgent || null,
    synthetic: e.synthetic !== false,
  };
}

function parseLogText(text) {
  const events = [];
  let rejected = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const ev = parseLine(line);
    if (ev) events.push(ev); else rejected++;
  }
  events.sort((a, b) => a.time - b.time);
  events.forEach((e, i) => { if (!e.id) e.id = `evt-${i + 1}`; });
  return { events, rejected };
}

module.exports = { parseLine, parseLogText, normalise };
