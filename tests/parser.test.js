'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { parseLine, parseLogText } = require('../lib/parser');

test('parses JSON log lines', () => {
  const e = parseLine(JSON.stringify({ ts: '2026-01-05T09:00:00Z', type: 'auth', user: 'a.okafor', ip: '102.89.1.2', country: 'NG', success: true, action: 'login' }));
  assert.equal(e.user, 'a.okafor'); assert.equal(e.success, true); assert.equal(e.country, 'NG');
});
test('parses key=value auth lines', () => {
  const e = parseLine('2026-01-05T09:14:00+01:00 auth user=t.bello ip=91.240.1.1 result=failure country=NG action=login');
  assert.equal(e.user, 't.bello'); assert.equal(e.success, false); assert.equal(e.type, 'auth');
});
test('parses Apache combined web logs', () => {
  const e = parseLine('203.0.113.77 - - [05/Jan/2026:09:14:00 +0100] "GET /.env HTTP/1.1" 404 256 "-" "zgrab/0.x"');
  assert.equal(e.type, 'web'); assert.equal(e.status, 404); assert.equal(e.path, '/.env'); assert.equal(e.ip, '203.0.113.77');
});
test('rejects malformed lines without throwing', () => {
  assert.equal(parseLine('not a log line at all'), null);
  assert.equal(parseLine('{broken json'), null);
  assert.equal(parseLine(''), null);
  assert.equal(parseLine(JSON.stringify({ type: 'auth' })), null); // missing ts/ip
});
test('parseLogText sorts, ids and counts rejected lines', () => {
  const { events, rejected } = parseLogText([
    JSON.stringify({ ts: '2026-01-05T10:00:00Z', type: 'auth', user: 'b', ip: '1.1.1.1', success: true }),
    'garbage',
    JSON.stringify({ ts: '2026-01-05T09:00:00Z', type: 'auth', user: 'a', ip: '1.1.1.2', success: true }),
  ].join('\n'));
  assert.equal(events.length, 2); assert.equal(rejected, 1);
  assert.equal(events[0].user, 'a'); assert.ok(events[0].id);
});
