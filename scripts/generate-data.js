'use strict';
/**
 * Reproducible SYNTHETIC dataset generator (seeded PRNG, no real client data).
 * 7 days of baseline auth + web traffic for a fictional company, with labelled
 * attack patterns embedded so every detection rule has something true to find.
 * Usage: node scripts/generate-data.js [outputPath]
 */
const fs = require('node:fs');
const path = require('node:path');

function mulberry32(seed) {
  return function () {
    seed |= 0; seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(9872026);
const pick = arr => arr[Math.floor(rand() * arr.length)];
const int = (min, max) => min + Math.floor(rand() * (max - min + 1));

const START = Date.UTC(2026, 0, 5, 0, 0, 0); // Mon 5 Jan 2026, UTC
const DAY = 24 * 60 * 60 * 1000;
const users = ['a.okafor','t.bello','m.ibrahim','c.nwosu','f.adeleke','k.mensah','s.olawale','r.eze','d.abu','n.igwe','p.osei','h.balogun','y.sule','b.okoro','l.adesina','g.musa','i. nwankwo'.replace(' ',''),'o.falana','e.obi','w.anjorin','admin.ops','admin.it','contractor.j','service.backup'];
const homeIp = Object.fromEntries(users.map((u, i) => [u, `102.89.${10 + i}.${int(2, 250)}`]));
const normalPaths = ['/', '/dashboard', '/login', '/products', '/products/42', '/search?q=shoes', '/account', '/orders', '/reports/monthly', '/api/v1/me', '/api/v1/orders', '/help', '/settings', '/invoices/2026-01'];
const agents = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'Mozilla/5.0 (Macintosh; Intel Mac OS X)', 'Mozilla/5.0 (Linux; Android 14)', 'Mozilla/5.0 (iPhone; CPU iPhone OS 17)'];

const events = [];
function add(time, e) { events.push({ ts: new Date(time).toISOString(), synthetic: true, ...e }); }

// ---- Baseline: business-hours-weighted normal traffic ----
for (let i = 0; i < 2200; i++) {
  const day = int(0, 6);
  const hourUtc = pick([6,7,7,8,8,9,9,10,10,11,12,13,14,14,15,15,16,17,18]); // 07:00-19:00 Lagos
  const time = START + day * DAY + hourUtc * 3600e3 + int(0, 3599) * 1000;
  const user = pick(users.slice(0, 20)); // admins/contractor handled in scenarios
  if (rand() < 0.42) {
    const success = rand() > 0.05;
    add(time, { type: 'auth', user, ip: homeIp[user], country: 'NG', success, action: 'login', userAgent: pick(agents) });
  } else {
    const status = rand() < 0.02 ? 404 : pick([200, 200, 200, 200, 201, 302]);
    add(time, { type: 'web', user, ip: homeIp[user], country: 'NG', method: pick(['GET','GET','GET','POST']),
      path: pick(normalPaths), status, success: status < 400, action: 'http_request', bytes: int(400, 90000), userAgent: pick(agents) });
  }
}
// Normal daytime admin logins (must NOT fire off-hours rule)
for (let d = 0; d < 7; d++) {
  add(START + d * DAY + 8 * 3600e3 + int(0, 1800) * 1000,
    { type: 'auth', user: 'admin.ops', ip: homeIp['admin.ops'], country: 'NG', success: true, action: 'login' });
  add(START + d * DAY + 9 * 3600e3 + int(0, 1800) * 1000,
    { type: 'auth', user: 'admin.it', ip: homeIp['admin.it'], country: 'NG', success: true, action: 'login' });
}

// ---- Embedded attack patterns (synthetic, labelled by scenario in README) ----
const at = (day, h, m, s = 0) => START + day * DAY + h * 3600e3 + m * 60e3 + s * 1000;

// 1. Brute force: 16 failures, one account, one IP, ~6 minutes (day 1)
for (let i = 0; i < 16; i++)
  add(at(1, 10, 2, i * 22), { type: 'auth', user: 'a.okafor', ip: '185.220.101.47', country: 'NL', success: false, action: 'login', userAgent: 'python-requests/2.32' });
// 1b. Second, smaller brute-force burst (day 5)
for (let i = 0; i < 12; i++)
  add(at(5, 13, 40, i * 30), { type: 'auth', user: 'r.eze', ip: '193.32.162.88', country: 'RO', success: false, action: 'login', userAgent: 'curl/8.5' });

// 2. Credential stuffing: 32 failures across 16 accounts, one IP (day 2)
for (let i = 0; i < 32; i++)
  add(at(2, 3, 15, i * 18), { type: 'auth', user: users[i % 16], ip: '45.155.204.19', country: 'RU', success: false, action: 'login', userAgent: 'Mozilla/5.0 (compatible; bot)' });

// 3. Success after failures: 8 failures then success, same user/IP (day 3)
for (let i = 0; i < 8; i++)
  add(at(3, 11, 5, i * 90), { type: 'auth', user: 't.bello', ip: '91.240.118.63', country: 'NG', success: false, action: 'login' });
add(at(3, 11, 18), { type: 'auth', user: 't.bello', ip: '91.240.118.63', country: 'NG', success: true, action: 'login' });

// 4. Impossible travel: Lagos -> London in 40 minutes (day 4)
add(at(4, 9, 0), { type: 'auth', user: 'm.ibrahim', ip: homeIp['m.ibrahim'], country: 'NG', success: true, action: 'login' });
add(at(4, 9, 40), { type: 'auth', user: 'm.ibrahim', ip: '86.14.220.105', country: 'GB', success: true, action: 'login' });

// 5. Privilege escalation attempts: denied sudo + role changes (day 2)
['sudo', 'sudo', 'role_change', 'grant_admin', 'sudo'].forEach((action, i) =>
  add(at(2, 14, 10 + i * 4), { type: 'auth', user: 'contractor.j', ip: '102.89.99.14', country: 'NG', success: false, action }));

// 6. SQL injection probes (day 1)
["/search?q=' OR 1=1--", "/products?id=1 UNION SELECT username,password FROM users",
 "/search?q=x' UNION SELECT NULL,NULL--", "/api/v1/orders?id=1;SELECT SLEEP(5)",
 "/search?q=' OR 1=1 /*", "/products?id=-1 UNION SELECT table_name FROM information_schema.tables"]
  .forEach((p, i) => add(at(1, 16, 20, i * 140),
    { type: 'web', user: null, ip: '203.0.113.77', country: 'CN', method: 'GET', path: encodeURI(p), status: 403, success: false, action: 'http_request', bytes: 512, userAgent: 'sqlmap/1.8' }));

// 7. XSS probes (day 4)
["/search?q=<script>alert(1)</script>", "/comment?body=<svg onload=alert(1)>",
 "/search?q=\"><script>alert(document.cookie)</script>", "/profile?name=<img src=x onerror=alert(1)>",
 "/search?q=javascript:alert(1)"]
  .forEach((p, i) => add(at(4, 15, 5, i * 200),
    { type: 'web', user: null, ip: '198.51.100.23', country: 'US', method: 'GET', path: encodeURI(p), status: 400, success: false, action: 'http_request', bytes: 384, userAgent: 'Mozilla/5.0' }));

// 8. 404 scanning burst: 36 paths in ~3 minutes (day 3), plus a smaller one (day 6)
const scanPaths = ['/.env', '/wp-admin', '/wp-login.php', '/.git/config', '/admin', '/phpmyadmin', '/config.php', '/backup.zip', '/.aws/credentials', '/server-status'];
for (let i = 0; i < 36; i++)
  add(at(3, 2, 30, i * 5), { type: 'web', user: null, ip: '185.220.101.47', country: 'NL', method: 'GET',
    path: scanPaths[i % scanPaths.length] + (i >= scanPaths.length ? `?v=${i}` : ''), status: 404, success: false, action: 'http_request', bytes: 256, userAgent: 'zgrab/0.x' });
for (let i = 0; i < 24; i++)
  add(at(6, 22, 10, i * 7), { type: 'web', user: null, ip: '45.155.204.19', country: 'RU', method: 'GET',
    path: scanPaths[i % scanPaths.length], status: 404, success: false, action: 'http_request', bytes: 256, userAgent: 'masscan/1.3' });

// 9. Off-hours admin logins: 02:17 and 03:44 Lagos = 01:17 / 02:44 UTC (days 2 and 5)
add(at(2, 1, 17), { type: 'auth', user: 'admin.ops', ip: '154.113.88.201', country: 'NG', success: true, action: 'login' });
add(at(5, 2, 44), { type: 'auth', user: 'admin.it', ip: '105.112.44.9', country: 'NG', success: true, action: 'login' });

events.sort((a, b) => new Date(a.ts) - new Date(b.ts));
events.forEach((e, i) => { e.id = `evt-${String(i + 1).padStart(4, '0')}`; });

const out = process.argv[2] || path.join(__dirname, '..', 'data', 'sample-logs.jsonl');
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, events.map(e => JSON.stringify(e)).join('\n') + '\n');
console.log(`Wrote ${events.length} synthetic events to ${out}`);
