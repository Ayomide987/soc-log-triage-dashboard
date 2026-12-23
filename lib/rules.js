'use strict';
/**
 * Detection rules engine.
 * Every rule: id, name, severity, MITRE ATT&CK mapping, description, and a
 * detect(events) -> alerts[] function. Alerts carry evidence (the exact
 * events that fired the rule) so an analyst never has to trust a black box.
 * Thresholds are deliberately simple and explainable — see README limitations.
 */
const MIN = 60 * 1000;
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };

function evidence(events) {
  return events.map(e => ({
    id: e.id, ts: e.ts, type: e.type, user: e.user, ip: e.ip,
    country: e.country, action: e.action, success: e.success,
    method: e.method, path: e.path, status: e.status,
  }));
}

function makeAlert(rule, key, events, extra = {}) {
  const sorted = [...events].sort((a, b) => a.time - b.time);
  return {
    id: `${rule.id}:${key}:${sorted[0].time}`,
    ruleId: rule.id,
    ruleName: rule.name,
    severity: rule.severity,
    mitre: rule.mitre,
    description: rule.description,
    sourceIp: 'sourceIp' in extra ? extra.sourceIp : (sorted[0] && sorted[0].ip) || null,
    user: 'user' in extra ? extra.user : (sorted[0] && sorted[0].user) || null,
    firstSeen: sorted[0].ts,
    lastSeen: sorted[sorted.length - 1].ts,
    count: sorted.length,
    summary: extra.summary || rule.description,
    evidence: evidence(sorted),
  };
}

function groupBy(events, keyFn) {
  const map = new Map();
  for (const e of events) {
    const k = keyFn(e);
    if (k == null) continue;
    if (!map.has(k)) map.set(k, []);
    map.get(k).push(e);
  }
  for (const list of map.values()) list.sort((a, b) => a.time - b.time);
  return map;
}

/** Emit one alert per burst: first window of `windowMs` holding >= threshold events. */
function burstAlerts(rule, groups, windowMs, threshold, summarise) {
  const alerts = [];
  for (const [key, list] of groups) {
    let i = 0;
    while (i < list.length) {
      let j = i;
      while (j < list.length && list[j].time - list[i].time <= windowMs) j++;
      const windowEvents = list.slice(i, j);
      if (windowEvents.length >= threshold) {
        alerts.push(makeAlert(rule, key, windowEvents, summarise(key, windowEvents)));
        i = j; // one alert per burst, not one per event
      } else {
        i++;
      }
    }
  }
  return alerts;
}

const failedAuth = e => e.type === 'auth' && !e.success && e.action === 'login';
const okAuth = e => e.type === 'auth' && e.success && e.action === 'login';

const RULES = [
  {
    id: 'brute-force',
    name: 'Brute force: repeated failed logins for one account',
    severity: 'high',
    mitre: { id: 'T1110.001', name: 'Brute Force: Password Guessing' },
    description: '10+ failed logins for the same user from the same IP within 10 minutes.',
    detect(events) {
      return burstAlerts(this, groupBy(events.filter(failedAuth), e => `${e.ip}|${e.user}`),
        10 * MIN, 10,
        (key, w) => ({ sourceIp: w[0].ip, user: w[0].user,
          summary: `${w.length} failed logins for "${w[0].user}" from ${w[0].ip} in 10 minutes.` }));
    },
  },
  {
    id: 'credential-stuffing',
    name: 'Credential stuffing: many accounts tried from one IP',
    severity: 'critical',
    mitre: { id: 'T1110.004', name: 'Brute Force: Credential Stuffing' },
    description: '20+ failed logins across 10+ distinct users from one IP within 15 minutes.',
    detect(events) {
      const alerts = [];
      for (const [ip, list] of groupBy(events.filter(failedAuth), e => e.ip)) {
        let i = 0;
        while (i < list.length) {
          let j = i;
          while (j < list.length && list[j].time - list[i].time <= 15 * MIN) j++;
          const w = list.slice(i, j);
          const users = new Set(w.map(e => e.user));
          if (w.length >= 20 && users.size >= 10) {
            alerts.push(makeAlert(this, ip, w, { sourceIp: ip, user: null,
              summary: `${w.length} failed logins across ${users.size} accounts from ${ip} in 15 minutes.` }));
            i = j;
          } else i++;
        }
      }
      return alerts;
    },
  },
  {
    id: 'success-after-failures',
    name: 'Successful login after many failures',
    severity: 'critical',
    mitre: { id: 'T1078', name: 'Valid Accounts' },
    description: 'A successful login for a user/IP preceded by 5+ failures in the previous 30 minutes — possible password finally guessed.',
    detect(events) {
      const alerts = [];
      const fails = groupBy(events.filter(failedAuth), e => `${e.ip}|${e.user}`);
      for (const ok of events.filter(okAuth)) {
        const prior = (fails.get(`${ok.ip}|${ok.user}`) || [])
          .filter(f => ok.time - f.time > 0 && ok.time - f.time <= 30 * MIN);
        if (prior.length >= 5) {
          alerts.push(makeAlert(this, `${ok.ip}|${ok.user}`, [...prior, ok],
            { sourceIp: ok.ip, user: ok.user,
              summary: `"${ok.user}" logged in from ${ok.ip} after ${prior.length} failures in 30 minutes.` }));
        }
      }
      return alerts;
    },
  },
  {
    id: 'impossible-travel',
    name: 'Impossible travel between countries',
    severity: 'high',
    mitre: { id: 'T1078', name: 'Valid Accounts' },
    description: 'Same account logs in successfully from two different countries within 2 hours.',
    detect(events) {
      const alerts = [];
      for (const [user, list] of groupBy(events.filter(e => okAuth(e) && e.country), e => e.user)) {
        for (let i = 1; i < list.length; i++) {
          const a = list[i - 1], b = list[i];
          if (a.country !== b.country && b.time - a.time <= 2 * 60 * MIN) {
            alerts.push(makeAlert(this, user, [a, b], { sourceIp: b.ip, user,
              summary: `"${user}" logged in from ${a.country} then ${b.country} within ${Math.max(1, Math.round((b.time - a.time) / MIN))} minutes.` }));
            i++; // suppress the mirror-image alert from the next normal login
          }
        }
      }
      return alerts;
    },
  },
  {
    id: 'privilege-escalation',
    name: 'Privilege escalation attempts',
    severity: 'high',
    mitre: { id: 'T1548', name: 'Abuse Elevation Control Mechanism' },
    description: '2+ denied sudo/role-change attempts by the same user from the same IP within 1 hour.',
    detect(events) {
      const attempts = events.filter(e => e.type === 'auth' && !e.success &&
        ['sudo', 'role_change', 'grant_admin'].includes(e.action));
      return burstAlerts(this, groupBy(attempts, e => `${e.ip}|${e.user}`), 60 * MIN, 2,
        (key, w) => ({ sourceIp: w[0].ip, user: w[0].user,
          summary: `${w.length} denied privilege-escalation attempts by "${w[0].user}" from ${w[0].ip}.` }));
    },
  },
  {
    id: 'sqli-probe',
    name: 'SQL injection probes',
    severity: 'high',
    mitre: { id: 'T1190', name: 'Exploit Public-Facing Application' },
    description: '3+ web requests from one IP containing SQL injection patterns (UNION SELECT, OR 1=1, information_schema, comment sequences) within 1 hour.',
    detect(events) {
      const pat = /(union\s+select|or\s+1\s*=\s*1|information_schema|'\s*--|sleep\s*\(|benchmark\s*\()/i;
      const hits = events.filter(e => e.type === 'web' && e.path && pat.test(decodeURIComponentSafe(e.path)));
      return burstAlerts(this, groupBy(hits, e => e.ip), 60 * MIN, 3,
        (ip, w) => ({ sourceIp: ip, user: null,
          summary: `${w.length} SQL-injection-pattern requests from ${ip}.` }));
    },
  },
  {
    id: 'xss-probe',
    name: 'Cross-site scripting (XSS) probes',
    severity: 'medium',
    mitre: { id: 'T1059.007', name: 'Command and Scripting Interpreter: JavaScript' },
    description: '3+ web requests from one IP containing script-injection patterns (<script, onerror=, javascript:) within 1 hour.',
    detect(events) {
      const pat = /(<\s*script|onerror\s*=|onload\s*=|javascript\s*:|<\s*svg)/i;
      const hits = events.filter(e => e.type === 'web' && e.path && pat.test(decodeURIComponentSafe(e.path)));
      return burstAlerts(this, groupBy(hits, e => e.ip), 60 * MIN, 3,
        (ip, w) => ({ sourceIp: ip, user: null,
          summary: `${w.length} XSS-pattern requests from ${ip}.` }));
    },
  },
  {
    id: 'scan-404-burst',
    name: 'Scanning: burst of 404 responses',
    severity: 'medium',
    mitre: { id: 'T1595.002', name: 'Active Scanning: Vulnerability Scanning' },
    description: '20+ HTTP 404 responses to one IP within 5 minutes — path/directory enumeration.',
    detect(events) {
      const hits = events.filter(e => e.type === 'web' && e.status === 404);
      return burstAlerts(this, groupBy(hits, e => e.ip), 5 * MIN, 20,
        (ip, w) => ({ sourceIp: ip, user: null,
          summary: `${w.length} 404 responses to ${ip} in 5 minutes (path enumeration).` }));
    },
  },
  {
    id: 'off-hours-admin',
    name: 'Off-hours admin login',
    severity: 'medium',
    mitre: { id: 'T1078.002', name: 'Valid Accounts: Domain Accounts' },
    description: 'Successful admin-account login between 00:00 and 05:00 Africa/Lagos time.',
    detect(events) {
      const alerts = [];
      for (const e of events.filter(okAuth)) {
        if (!/(^|[._-])admin/i.test(e.user || '')) continue;
        const lagosHour = new Date(e.time + 60 * MIN).getUTCHours(); // Lagos = UTC+1, no DST
        if (lagosHour < 5) {
          alerts.push(makeAlert(this, `${e.ip}|${e.user}`, [e],
            { sourceIp: e.ip, user: e.user,
              summary: `Admin account "${e.user}" logged in at ${String(lagosHour).padStart(2, '0')}:xx Lagos time from ${e.ip}.` }));
        }
      }
      return alerts;
    },
  },
];

function decodeURIComponentSafe(s) {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; }
}

function detectAll(events) {
  const alerts = RULES.flatMap(rule => rule.detect(events));
  alerts.sort((a, b) =>
    (SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]) ||
    (new Date(b.firstSeen) - new Date(a.firstSeen)));
  return alerts;
}

module.exports = { RULES, detectAll, SEVERITY_RANK };
