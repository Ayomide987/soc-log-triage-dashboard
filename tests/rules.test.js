'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { RULES, detectAll } = require('../lib/rules');
const { normalise, parseLogText } = require('../lib/parser');

const T0 = Date.UTC(2026, 0, 5, 9, 0, 0);
let seq = 0;
const ev = (offsetSec, fields) => normalise({
  id: `t-${++seq}`, ts: new Date(T0 + offsetSec * 1000).toISOString(),
  type: 'auth', user: 'a.okafor', ip: '102.89.1.2', country: 'NG',
  success: true, action: 'login', ...fields,
});
const rule = id => RULES.find(r => r.id === id);

test('there are at least 8 rules, each with MITRE mapping and severity', () => {
  assert.ok(RULES.length >= 8);
  for (const r of RULES) {
    assert.match(r.mitre.id, /^T\d{4}(\.\d{3})?$/);
    assert.ok(['critical', 'high', 'medium', 'low'].includes(r.severity));
    assert.ok(r.description.length > 20);
  }
});

test('brute-force fires on 10 failures / 10 min, not on 9', () => {
  const mk = n => Array.from({ length: n }, (_, i) => ev(i * 30, { success: false, ip: '185.1.1.1' }));
  assert.equal(rule('brute-force').detect(mk(10)).length, 1);
  assert.equal(rule('brute-force').detect(mk(9)).length, 0);
});
test('credential-stuffing fires on many accounts from one IP', () => {
  const events = Array.from({ length: 24 }, (_, i) =>
    ev(i * 20, { success: false, ip: '45.1.1.1', user: `user${i % 12}` }));
  const alerts = rule('credential-stuffing').detect(events);
  assert.equal(alerts.length, 1); assert.equal(alerts[0].severity, 'critical');
});
test('success-after-failures fires, and needs the success', () => {
  const fails = Array.from({ length: 6 }, (_, i) => ev(i * 60, { success: false, ip: '91.1.1.1' }));
  assert.equal(rule('success-after-failures').detect(fails).length, 0);
  assert.equal(rule('success-after-failures').detect([...fails, ev(420, { ip: '91.1.1.1' })]).length, 1);
});
test('impossible-travel fires NG->GB in 40 min, not NG->NG or slow travel', () => {
  assert.equal(rule('impossible-travel').detect([ev(0, {}), ev(2400, { country: 'GB', ip: '86.1.1.1' })]).length, 1);
  assert.equal(rule('impossible-travel').detect([ev(0, {}), ev(2400, {})]).length, 0);
  assert.equal(rule('impossible-travel').detect([ev(0, {}), ev(5 * 3600, { country: 'GB', ip: '86.1.1.1' })]).length, 0);
});
test('privilege-escalation fires on denied sudo/role attempts', () => {
  const events = [ev(0, { success: false, action: 'sudo', user: 'contractor.j' }),
                  ev(300, { success: false, action: 'grant_admin', user: 'contractor.j' })];
  assert.equal(rule('privilege-escalation').detect(events).length, 1);
  assert.equal(rule('privilege-escalation').detect(events.slice(0, 1)).length, 0);
});
test('sqli-probe fires on injection patterns, not normal search', () => {
  const hits = ["'/search?q=' OR 1=1--", '/x?id=1 UNION SELECT a FROM users', '/y?q=information_schema']
    .map((p, i) => ev(i * 60, { type: 'web', user: null, ip: '203.0.113.1', method: 'GET', path: encodeURI(p.slice(1)), status: 403, success: false, action: 'http_request' }));
  assert.equal(rule('sqli-probe').detect(hits).length, 1);
  const clean = [ev(0, { type: 'web', path: '/search?q=shoes', status: 200, action: 'http_request' })];
  assert.equal(rule('sqli-probe').detect(clean).length, 0);
});
test('xss-probe fires on script patterns', () => {
  const hits = ['/s?q=<script>alert(1)</script>', '/s?q=<svg onload=alert(1)>', '/s?q=javascript:alert(1)']
    .map((p, i) => ev(i * 60, { type: 'web', user: null, ip: '198.51.100.1', method: 'GET', path: encodeURI(p), status: 400, success: false, action: 'http_request' }));
  assert.equal(rule('xss-probe').detect(hits).length, 1);
});
test('scan-404-burst fires on 20+ 404s in 5 min, not on a few', () => {
  const mk = n => Array.from({ length: n }, (_, i) =>
    ev(i * 10, { type: 'web', user: null, ip: '185.2.2.2', method: 'GET', path: '/.env', status: 404, success: false, action: 'http_request' }));
  assert.equal(rule('scan-404-burst').detect(mk(20)).length, 1);
  assert.equal(rule('scan-404-burst').detect(mk(5)).length, 0);
});
test('off-hours-admin fires at 02:xx Lagos, not in daytime, not for normal users', () => {
  const night = normalise({ ts: '2026-01-05T01:17:00Z', type: 'auth', user: 'admin.ops', ip: '154.1.1.1', country: 'NG', success: true, action: 'login' }); // 02:17 Lagos
  const day = normalise({ ts: '2026-01-05T08:17:00Z', type: 'auth', user: 'admin.ops', ip: '154.1.1.1', country: 'NG', success: true, action: 'login' });
  const normalUserNight = normalise({ ts: '2026-01-05T01:17:00Z', type: 'auth', user: 'a.okafor', ip: '154.1.1.2', country: 'NG', success: true, action: 'login' });
  assert.equal(rule('off-hours-admin').detect([night]).length, 1);
  assert.equal(rule('off-hours-admin').detect([day]).length, 0);
  assert.equal(rule('off-hours-admin').detect([normalUserNight]).length, 0);
});

test('FALSE-POSITIVE CHECK: clean traffic produces zero alerts from every rule', () => {
  const clean = [];
  for (let i = 0; i < 60; i++) {
    clean.push(ev(i * 600, { user: `user${i % 8}`, ip: `102.89.2.${i % 8}` })); // normal logins, NG
    clean.push(ev(i * 600 + 60, { type: 'web', user: `user${i % 8}`, ip: `102.89.2.${i % 8}`,
      method: 'GET', path: '/dashboard', status: 200, action: 'http_request' }));
  }
  clean.push(ev(100, { success: false })); // one typo'd password
  clean.push(ev(200, { type: 'web', path: '/old-page', status: 404, success: false, action: 'http_request' }));
  assert.deepEqual(detectAll(clean), []);
});

test('alerts carry evidence, severity order and MITRE ids', () => {
  const events = Array.from({ length: 12 }, (_, i) => ev(i * 20, { success: false, ip: '185.9.9.9' }));
  const [alert] = detectAll(events);
  assert.equal(alert.ruleId, 'brute-force');
  assert.equal(alert.evidence.length, 12);
  assert.equal(alert.sourceIp, '185.9.9.9');
  assert.match(alert.mitre.id, /^T1110/);
});

test('bundled synthetic dataset: 2,000+ events, every rule fires at least once', () => {
  const text = fs.readFileSync(path.join(__dirname, '..', 'data', 'sample-logs.jsonl'), 'utf8');
  const { events, rejected } = parseLogText(text);
  assert.ok(events.length >= 2000, `expected 2000+ events, got ${events.length}`);
  assert.equal(rejected, 0);
  assert.ok(events.every(e => e.synthetic));
  const alerts = detectAll(events);
  for (const r of RULES) {
    assert.ok(alerts.some(a => a.ruleId === r.id), `rule ${r.id} did not fire on dataset`);
  }
});
