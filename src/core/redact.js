import { createHash } from 'node:crypto';

/** Redacted preview safe to show and store: "sk-a…Q2 (51 chars)". Never more than 4+2 chars of the value. */
export function redact(value) {
  const v = String(value ?? '');
  if (v.length <= 8) return '•'.repeat(Math.max(4, v.length));
  const head = v.slice(0, Math.min(4, Math.floor(v.length / 6)));
  const tail = v.slice(-2);
  return `${head}…${tail} (${v.length} chars)`;
}

/** Stable identity for a secret without storing it: first 16 hex of sha256. */
export function fingerprint(value) {
  return createHash('sha256').update(String(value)).digest('hex').slice(0, 16);
}

/** Shannon entropy in bits per character. */
export function entropy(s) {
  if (!s) return 0;
  const freq = new Map();
  for (const ch of s) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const c of freq.values()) { const p = c / s.length; h -= p * Math.log2(p); }
  return h;
}

const PLACEHOLDER_RE = /^(?:|x+|\*+|\.+|-+|0+|changeme|change[-_ ]?me|replace[-_ ]?me|todo|tbd|none|null|undefined|empty|secret|password|example|sample|dummy|fake|test|placeholder|your[-_ ]?.*|<.*>|\$\{.*\}|\{\{.*\}\}|xxx.*|.*here|insert.*|enter.*|add[-_ ]?your.*|my[-_ ]?.*key)$/i;

/** True for values like "", "changeme", "your-api-key-here", "<token>", "${FOO}", "xxxx". */
export function isPlaceholder(value) {
  const v = String(value ?? '').trim().replace(/^['"]|['"]$/g, '');
  if (PLACEHOLDER_RE.test(v)) return true;
  if (/^(.)\1{5,}$/.test(v)) return true;               // aaaaaaa
  if (/(EXAMPLE|example|SAMPLE|DUMMY|dummy|fake|FAKE|test_?key|TEST_?KEY)/.test(v)) return true;
  return false;
}

const TEST_PATH_RE = /(^|\/)(tests?|__tests__|spec|specs|fixtures?|__fixtures__|__mocks__|mocks?|testdata|test-data|examples?|samples?|e2e|cypress|playwright)(\/|$)|[._-](test|spec)\.[a-z0-9]+$|_test\.(go|py|dart)$|(^|\/)test_[^/]+\.py$|\.stories\.[jt]sx?$|(^|\/)mocks?[-_.][^/]+$|[._-]mocks?\.[a-z0-9]+$/i;

/** True for test / fixture / example paths, where hits are usually fake. */
export function isTestPath(relPath) { return TEST_PATH_RE.test(relPath); }

/** Strip quotes and inline comments from a .env value. */
export function cleanEnvValue(raw) {
  let v = String(raw ?? '').trim();
  if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) return v.slice(1, -1);
  const hash = v.search(/\s#/);
  if (hash !== -1) v = v.slice(0, hash).trim();
  return v;
}

/** Secret-ish variable name. */
export const SECRETISH_NAME_RE = /(SECRET|TOKEN|PASSWORD|PASSWD|PWD|PRIVATE|API_?KEY|ACCESS_?KEY|AUTH|CREDENTIAL|SIGNING|WEBHOOK|DSN|CONNECTION_?STRING|DATABASE_URL|DB_URL|SERVICE_ROLE|CLIENT_SECRET)/i;
