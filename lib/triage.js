'use strict';
const fs = require('node:fs');
const path = require('node:path');

const STATUSES = ['new', 'investigating', 'escalated', 'closed-benign', 'closed-confirmed'];
/** Allowed analyst transitions. Closed alerts can be reopened to investigating. */
const TRANSITIONS = {
  'new': ['investigating', 'escalated', 'closed-benign', 'closed-confirmed'],
  'investigating': ['escalated', 'closed-benign', 'closed-confirmed'],
  'escalated': ['investigating', 'closed-benign', 'closed-confirmed'],
  'closed-benign': ['investigating'],
  'closed-confirmed': ['investigating'],
};

class TriageStore {
  constructor(file) {
    this.file = file;
    this.state = {};
    if (file && fs.existsSync(file)) {
      try { this.state = JSON.parse(fs.readFileSync(file, 'utf8')); }
      catch { this.state = {}; } // corrupt state must not take the SOC down
    }
  }
  save() {
    if (!this.file) return;
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = `${this.file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2));
    fs.renameSync(tmp, this.file); // atomic-ish: no half-written state file
  }
  get(alertId) {
    return this.state[alertId] || { status: 'new', notes: [], history: [] };
  }
  /** Merge detection output with analyst state. */
  decorate(alert) {
    const t = this.get(alert.id);
    return { ...alert, status: t.status, notes: t.notes, history: t.history };
  }
  setStatus(alertId, status, author = 'analyst', now = new Date()) {
    if (!STATUSES.includes(status)) throw new Error(`Unknown status: ${status}`);
    const cur = this.get(alertId);
    if (cur.status === status) return cur;
    if (!TRANSITIONS[cur.status].includes(status)) {
      throw new Error(`Invalid transition: ${cur.status} -> ${status}`);
    }
    const entry = {
      status, notes: cur.notes,
      history: [...cur.history, { from: cur.status, to: status, by: author, at: now.toISOString() }],
    };
    this.state[alertId] = entry;
    this.save();
    return entry;
  }
  addNote(alertId, text, author = 'analyst', now = new Date()) {
    if (!text || !String(text).trim()) throw new Error('Note text is required');
    const cur = this.get(alertId);
    const entry = {
      status: cur.status, history: cur.history,
      notes: [...cur.notes, { text: String(text).trim(), by: author, at: now.toISOString() }],
    };
    this.state[alertId] = entry;
    this.save();
    return entry;
  }
}

function computeMetrics(alerts) {
  const bySeverity = {}, byStatus = {}, byRule = {};
  const ipCounts = new Map(), userCounts = new Map();
  let closed = 0, triageDurationsMs = [], ackDurationsMs = [];
  for (const a of alerts) {
    bySeverity[a.severity] = (bySeverity[a.severity] || 0) + 1;
    byStatus[a.status] = (byStatus[a.status] || 0) + 1;
    byRule[a.ruleId] = (byRule[a.ruleId] || 0) + 1;
    if (a.sourceIp) ipCounts.set(a.sourceIp, (ipCounts.get(a.sourceIp) || 0) + 1);
    if (a.user) userCounts.set(a.user, (userCounts.get(a.user) || 0) + 1);
    const hist = a.history || [];
    const firstAction = hist[0];
    const closeAction = [...hist].reverse().find(h => h.to.startsWith('closed-'));
    if (firstAction) ackDurationsMs.push(new Date(firstAction.at) - new Date(a.firstSeen));
    if (closeAction && a.status.startsWith('closed-')) {
      closed++;
      // MTTR-style: first analyst action -> closure (falls back to alert time)
      const start = firstAction ? new Date(firstAction.at) : new Date(a.firstSeen);
      triageDurationsMs.push(new Date(closeAction.at) - start);
    }
  }
  const avg = xs => xs.length ? Math.round(xs.reduce((s, x) => s + x, 0) / xs.length) : null;
  const top = map => [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5)
    .map(([key, count]) => ({ key, count }));
  return {
    totalAlerts: alerts.length,
    bySeverity, byStatus, byRule,
    closedAlerts: closed,
    openAlerts: alerts.length - closed,
    meanTimeToAcknowledgeMs: avg(ackDurationsMs),
    meanTimeToResolveMs: avg(triageDurationsMs),
    topSourceIps: top(ipCounts),
    topUsers: top(userCounts),
  };
}

module.exports = { TriageStore, computeMetrics, STATUSES, TRANSITIONS };
