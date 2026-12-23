// What happens to findings after the scanners ran: keep raw secrets out of them, spot a key reused across
// projects, and apply .snugwardignore files. Used by the full scan (runner.js) and by snugward-scan (free/).
import path from 'node:path';
import { readText } from './fsutil.js';
import { findingId } from './ids.js';
import { redact } from './redact.js';
import { compileGlob } from './glob.js';

/** Leak guard: if any registered raw secret appears anywhere in a finding, replace it with a redaction. */
export function guardFinding(f, secrets) {
  if (!secrets.size) return f;
  let json = JSON.stringify(f);
  let hit = false;
  for (const s of secrets) {
    if (json.includes(s)) { hit = true; json = json.split(s).join(redact(s).replace(/"/g, '')); }
  }
  if (!hit) return f;
  const g = JSON.parse(json);
  (g.tags ||= []).push('redacted-by-guard');
  return g;
}

/** Same secret (by fingerprint) in 2+ projects → one finding describing the blast radius. */
export function crossProjectReuse(findings) {
  const groups = new Map();
  for (const f of findings) {
    if (!f.fingerprint || f.severity === 'info' || f.tags?.includes('test-fixture')) continue;
    const g = groups.get(f.fingerprint) || new Map();
    g.set(f.target, f);
    groups.set(f.fingerprint, g);
  }
  const out = [];
  for (const [fp, byTarget] of groups) {
    if (byTarget.size < 2) continue;
    const list = [...byTarget.values()];
    const names = list.map((f) => f.project || path.basename(f.target));
    out.push({
      id: findingId('secret.reused-across-projects', 'multi', {}, fp),
      ruleId: 'secret.reused-across-projects',
      title: `Same secret used in ${list.length} projects: ${names.slice(0, 4).join(', ')}${names.length > 4 ? '…' : ''}`,
      category: 'secret', severity: 'medium', confidence: 'confirmed', target: 'multi',
      project: names.join(', '), fingerprint: fp, evidence: list[0].evidence,
      why: 'If this key leaks from any one project, every project that shares it is exposed, and rotating it means updating all of them at once.',
      fix: { steps: ['Create a separate key per project (most providers allow several keys per account).', `Update: ${names.join(', ')}.`, 'Revoke the shared key once every project uses its own.'] },
      tags: ['blast-radius'],
    });
  }
  return out;
}

/** Ignore files, newest name first: projects that still have a .bastionignore (Snugward's old name) keep it working. */
const IGNORE_FILES = ['.snugwardignore', '.bastionignore'];

export async function loadSnugwardIgnores(projects) {
  const rules = [];
  for (const p of projects) for (const name of IGNORE_FILES) {
    const t = await readText(path.join(p.path, name), 64 * 1024);
    if (!t) continue;
    for (const raw of t.split('\n')) {
      const line = raw.replace(/#.*/, '').trim();
      if (!line) continue;
      const [rule, glob] = line.split(/\s+/, 2);
      rules.push({ target: p.path, rule, match: glob ? globMatch(glob) : null });
    }
  }
  return rules;
}

// `*` matches anything ("/" too); everything else is literal. A state machine, not a RegExp: the repo
// being scanned writes this file, and `a*a*a*…b` as a RegExp backtracks exponentially.
const globMatch = (g) => compileGlob(g, { star: 'any', globstar: false, question: false, classes: false, escapes: false });

/**
 * .snugwardignore is written by the repo itself, so a hostile repo could use it to hide exactly what makes it
 * dangerous. It can't hide high or critical supply-chain findings (code that runs when the repo is opened
 * or installed); a person can still ignore those from the dashboard or with `snugward ignore`.
 */
export function isIgnoredByFile(f, rules) {
  if (f.category === 'supply-chain' && (f.severity === 'critical' || f.severity === 'high')) return false;
  for (const r of rules) {
    if (r.target !== f.target) continue;
    const ruleMatch = r.rule === f.id || r.rule === f.ruleId || (r.rule.endsWith('*') && f.ruleId.startsWith(r.rule.slice(0, -1)));
    if (!ruleMatch) continue;
    if (!r.match || (f.location?.file && r.match(f.location.file))) return true;
  }
  return false;
}
