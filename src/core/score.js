import { SEVERITIES } from './types.js';

// Each severity costs at most CAP points, approached with diminishing returns (1 - e^(-n/K)), so
// one critical always hurts a lot, the tenth low barely moves the score, and a big machine with many
// small findings still gets a score that can move when you fix things. "possible" counts half.
// ui/components/format.js (estimateScore) mirrors these numbers for the live estimate during a scan.
export const CAP = { critical: 55, high: 25, medium: 14, low: 6, info: 0 };
export const K = { critical: 0.7, high: 3, medium: 6, low: 15, info: 1 };
export const CONF_WEIGHT = { confirmed: 1, likely: 0.85, possible: 0.5 };

export function scoreFromFindings(findings) {
  const n = {};
  for (const f of findings) n[f.severity] = (n[f.severity] || 0) + (CONF_WEIGHT[f.confidence] ?? 1);
  let penalty = 0;
  for (const [sev, cnt] of Object.entries(n)) penalty += (CAP[sev] ?? 0) * (1 - Math.exp(-cnt / (K[sev] ?? 1)));
  return Math.max(0, Math.min(100, Math.round(100 - penalty)));
}

/** @param {import('./types.js').Finding[]} findings @returns {import('./types.js').Score} */
export function computeScore(findings) {
  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  const byCategory = {};
  for (const f of findings) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
    byCategory[f.category] = (byCategory[f.category] || 0) + 1;
  }
  const value = scoreFromFindings(findings);
  const grade = value >= 90 ? 'A' : value >= 75 ? 'B' : value >= 60 ? 'C' : value >= 40 ? 'D' : 'F';
  return { value, grade, bySeverity, byCategory };
}

const ORDER = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
const CONF = { confirmed: 0, likely: 1, possible: 2 };

/** Most important first. */
export function sortFindings(findings) {
  return [...findings].sort((a, b) =>
    ORDER[a.severity] - ORDER[b.severity] ||
    CONF[a.confidence] - CONF[b.confidence] ||
    (a.project || '').localeCompare(b.project || '') ||
    a.title.localeCompare(b.title));
}
