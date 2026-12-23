'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { TriageStore, computeMetrics } = require('../lib/triage');

const tmpFile = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'soc-')), 'state.json');

test('status transitions follow the analyst workflow', () => {
  const s = new TriageStore(null);
  assert.equal(s.get('a1').status, 'new');
  s.setStatus('a1', 'investigating');
  s.setStatus('a1', 'escalated');
  s.setStatus('a1', 'closed-confirmed');
  assert.equal(s.get('a1').status, 'closed-confirmed');
  assert.equal(s.get('a1').history.length, 3);
});
test('invalid transitions and statuses are rejected', () => {
  const s = new TriageStore(null);
  s.setStatus('a1', 'closed-benign');
  assert.throws(() => s.setStatus('a1', 'escalated'), /Invalid transition/);
  assert.throws(() => s.setStatus('a1', 'whatever'), /Unknown status/);
  s.setStatus('a1', 'investigating'); // reopening is allowed
  assert.equal(s.get('a1').status, 'investigating');
});
test('notes require text and are stored with author/time', () => {
  const s = new TriageStore(null);
  assert.throws(() => s.addNote('a1', '  '), /required/);
  s.addNote('a1', 'Blocked IP at firewall', 'ayomide');
  assert.equal(s.get('a1').notes[0].text, 'Blocked IP at firewall');
  assert.equal(s.get('a1').notes[0].by, 'ayomide');
});
test('triage state persists to JSON and survives reload', () => {
  const file = tmpFile();
  const s1 = new TriageStore(file);
  s1.setStatus('a1', 'investigating', 'ayomide');
  s1.addNote('a1', 'Checking with user', 'ayomide');
  const s2 = new TriageStore(file);
  assert.equal(s2.get('a1').status, 'investigating');
  assert.equal(s2.get('a1').notes.length, 1);
});
test('metrics: counts, top IPs/users, MTTR-style resolution time', () => {
  const base = { ruleId: 'brute-force', severity: 'high', sourceIp: '1.1.1.1', user: 'a.okafor',
    firstSeen: '2026-01-05T09:00:00Z', notes: [] };
  const alerts = [
    { ...base, id: '1', status: 'closed-confirmed',
      history: [{ from: 'new', to: 'investigating', by: 'x', at: '2026-01-05T09:10:00Z' },
                { from: 'investigating', to: 'closed-confirmed', by: 'x', at: '2026-01-05T09:40:00Z' }] },
    { ...base, id: '2', status: 'new', severity: 'critical', sourceIp: '2.2.2.2', history: [] },
  ];
  const m = computeMetrics(alerts);
  assert.equal(m.totalAlerts, 2);
  assert.equal(m.bySeverity.critical, 1);
  assert.equal(m.closedAlerts, 1); assert.equal(m.openAlerts, 1);
  assert.equal(m.meanTimeToResolveMs, 30 * 60 * 1000); // 09:10 -> 09:40
  assert.equal(m.meanTimeToAcknowledgeMs, 10 * 60 * 1000);
  assert.equal(m.topUsers[0].key, 'a.okafor');
});
test('metrics with no triage yet return null times, not NaN', () => {
  const m = computeMetrics([{ id: '1', ruleId: 'x', severity: 'low', status: 'new',
    sourceIp: '1.1.1.1', user: null, firstSeen: '2026-01-05T09:00:00Z', history: [], notes: [] }]);
  assert.equal(m.meanTimeToResolveMs, null);
  assert.equal(m.openAlerts, 1);
});
