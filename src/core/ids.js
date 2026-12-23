import { createHash } from 'node:crypto';

/**
 * Stable finding id so ignores and history survive re-scans.
 * @param {string} ruleId @param {string} target
 * @param {{file?: string, line?: number, detail?: string}} [location]
 * @param {string} [extra] fingerprint or key name
 */
export function findingId(ruleId, target, location = {}, extra = '') {
  const h = createHash('sha1');
  h.update([ruleId, target, location.file ?? '', location.detail ?? '', extra].join('\u0000'));
  return h.digest('hex').slice(0, 12);
}

export function reportId() {
  return new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14) + '-' + Math.random().toString(36).slice(2, 6);
}
