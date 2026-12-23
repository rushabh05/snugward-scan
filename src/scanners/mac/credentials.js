// Credentials on disk (PLAN §4.9) + AI agent / MCP config hygiene in $HOME (§4.6).
// Every value read here is passed to ctx.registerSecret() and only ever appears in output as a
// redact() preview or a fingerprint(). Nothing is printed, nothing is modified.
import path from 'node:path';
import { promises as fs } from 'node:fs';
import { readText, readJSON, listDir, exists } from '../../core/fsutil.js';
import { fingerprint, redact, entropy, isPlaceholder, SECRETISH_NAME_RE } from '../../core/redact.js';
import {
  sys, macFinding, chmodAction, tilde, modeBits, readHead, findLineSecrets, maskLine, isReference, KNOWN_TOKENS,
  parseJSONC, mayTouchProtected,
} from './_util.js';
import { mcpFixable } from '../../core/fix-secrets.js';

/** @typedef {import('../../core/types.js').Finding} Finding */

const octal = (m) => (m & 0o777).toString(8);
const loose = (m) => m != null && (m & 0o077) !== 0;

/** Generic "this credential file is readable by other users" finding (with chmod fix). */
async function permFinding(file, home, what, severity = 'medium', want = '600') {
  const m = await modeBits(file);
  if (!loose(m)) return null;
  return macFinding({
    ruleId: 'credential.loose-permissions',
    title: `${tilde(file, home)} is readable by other users (mode ${octal(m)})`,
    category: 'credential', severity, file,
    evidence: `mode ${octal(m)}, expected ${want}`,
    why: `${what} should be readable only by you. With mode ${octal(m)}, other accounts on this Mac (and any process running as them) can read it.`,
    steps: [`Run: chmod ${want} "${file}"`],
    action: chmodAction(file, want),
  });
}

function stripQuotes(v) { return String(v ?? '').trim().replace(/^(['"])(.*)\1$/, '$2'); }

/** Literal-secret test for config values (env vars, headers, tokens in files). */
function literalSecret(key, value) {
  const raw = stripQuotes(value).replace(/^(Bearer|Basic|token|Token|Bot)\s+/, '');
  if (!raw || raw.length < 8 || isReference(raw) || isPlaceholder(raw)) return null;
  if (/\$\{[^}]+\}|\{env:[^}]+\}|\$\{\{/.test(raw)) return null;                 // ${VAR} templates anywhere
  if (/^(true|false|\d+|https?:\/\/[^@?]*|\/[\w./-]*|~[\w./-]*)$/i.test(raw)) return null;
  if (KNOWN_TOKENS.some((t) => { t.re.lastIndex = 0; const ok = t.re.test(raw); t.re.lastIndex = 0; return ok; })) return raw;
  if (key && (SECRETISH_NAME_RE.test(key) || /^authorization$/i.test(key) || /(^|[_-])(key|pat)$/i.test(key))) return raw;
  // Identifiers, names and locations are not secrets even when they look random.
  if (key && /(^|[_-])(id|ids|url|uri|host|hostname|path|name|region|user|username|project|org|organization|team|workspace|email|model|version|mode|env|dir|port|domain|bucket|database|db|schema|account)$/i.test(key)) return null;
  if (raw.length >= 20 && entropy(raw) >= 3.5 && /\d/.test(raw) && /[A-Za-z]/.test(raw) && !/\s/.test(raw)) return raw;
  return null;
}

// ---------------------------------------------------------------------------
// Classic credential files
// ---------------------------------------------------------------------------

function parseIni(text) {
  /** @type {Record<string, Record<string,string>>} */
  const out = {};
  let sec = '';
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#') || t.startsWith(';')) continue;
    const s = /^\[(.+)\]$/.exec(t);
    if (s) { sec = s[1].trim().replace(/^profile\s+/, ''); out[sec] ??= {}; continue; }
    const kv = /^([^=:]+?)\s*[=:]\s*(.*)$/.exec(t);
    if (kv) { out[sec] ??= {}; out[sec][kv[1].trim().toLowerCase()] = kv[2].trim(); }
  }
  return out;
}

async function aws(ctx) {
  const out = [];
  for (const file of [path.join(ctx.home, '.aws/credentials'), path.join(ctx.home, '.aws/config')]) {
    const text = await readText(file);
    if (text == null) continue;
    const ini = parseIni(text);
    const longLived = [];
    for (const [profile, kv] of Object.entries(ini)) {
      const id = kv.aws_access_key_id, secret = kv.aws_secret_access_key;
      if (!secret || isPlaceholder(secret) || isReference(secret)) continue;
      ctx.registerSecret(secret); if (id) ctx.registerSecret(id);
      if (kv.aws_session_token) { ctx.registerSecret(kv.aws_session_token); continue; }  // temporary STS creds
      if (id && /^ASIA/.test(id)) continue;
      longLived.push({ profile, id, secret });
    }
    if (longLived.length) {
      out.push(macFinding({
        ruleId: 'credential.aws-long-lived-key',
        title: `${longLived.length} long-lived AWS access key${longLived.length > 1 ? 's' : ''} in ${tilde(file, ctx.home)}`,
        category: 'credential', severity: 'medium', file,
        detail: longLived.map((k) => k.profile).join(','),
        evidence: longLived.slice(0, 5).map((k) => `[${k.profile}] ${k.id ? redact(k.id) : 'key'}`).join(', '),
        fingerprint: longLived.length === 1 ? fingerprint(longLived[0].secret) : undefined,
        why: 'Long-lived AWS keys never expire. Infostealers copy ~/.aws/credentials first, and whoever has it can use your AWS account until you rotate the key. Snugward cannot see the key\'s age offline — check it in the IAM console.',
        steps: [
          'Prefer short-lived credentials: aws configure sso (IAM Identity Center), or aws-vault which keeps keys in the Keychain.',
          'If you keep static keys, rotate them regularly (aws iam create-access-key, update the file, aws iam delete-access-key) and limit their IAM permissions.',
        ],
      }));
      const p = await permFinding(file, ctx.home, 'AWS credentials', 'high');
      if (p) out.push(p);
    }
  }
  return out;
}

async function npmrc(ctx) {
  const file = path.join(ctx.home, '.npmrc');
  const text = await readText(file);
  if (text == null) return [];
  const hits = [];
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*((?:\/\/[^\s=]+:)?)(_authToken|_auth|_password)\s*=\s*(.+?)\s*$/.exec(line);
    if (!m) continue;
    const v = stripQuotes(m[3]);
    if (!v || isReference(v) || /\$\{/.test(v) || isPlaceholder(v)) continue;
    ctx.registerSecret(v);
    hits.push({ registry: m[1].replace(/^\/\/|:$/g, '') || 'default registry', key: m[2], v });
  }
  if (!hits.length) return [];
  const out = [macFinding({
    ruleId: 'credential.npm-token',
    title: `npm token stored in plaintext in ${tilde(file, ctx.home)}`,
    category: 'credential', severity: 'medium', file,
    evidence: hits.map((h) => `${h.registry} ${h.key}=${redact(h.v)}`).join(', '),
    fingerprint: hits.length === 1 ? fingerprint(hits[0].v) : undefined,
    why: 'An npm token with publish rights lets an attacker push a malicious version of any package you maintain — a supply-chain attack on everyone who installs it.',
    steps: [
      'Use a granular, read-only or short-lived token where possible (npmjs.com › Access Tokens), and enable 2FA for publishing.',
      'Reference it from the environment instead: //registry.npmjs.org/:_authToken=${NPM_TOKEN}',
    ],
  })];
  const p = await permFinding(file, ctx.home, 'Your npm token');
  if (p) out.push(p);
  return out;
}

async function pypirc(ctx) {
  const file = path.join(ctx.home, '.pypirc');
  const text = await readText(file);
  if (text == null) return [];
  const ini = parseIni(text);
  const hits = Object.entries(ini).filter(([, kv]) => kv.password && !isPlaceholder(kv.password) && !isReference(kv.password));
  if (!hits.length) return [];
  hits.forEach(([, kv]) => ctx.registerSecret(kv.password));
  const out = [macFinding({
    ruleId: 'credential.pypi-password',
    title: `PyPI password/token stored in plaintext in ${tilde(file, ctx.home)}`,
    category: 'credential', severity: 'medium', file,
    evidence: hits.map(([sec, kv]) => `[${sec}] password=${redact(kv.password)}`).join(', '),
    fingerprint: hits.length === 1 ? fingerprint(hits[0][1].password) : undefined,
    why: 'A PyPI token lets an attacker publish malicious releases of your packages.',
    steps: ['Use project-scoped API tokens and keep them in the Keychain (pip install keyring; twine uses it automatically), then remove the password line.'],
  })];
  const p = await permFinding(file, ctx.home, 'Your PyPI credentials');
  if (p) out.push(p);
  return out;
}

async function docker(ctx) {
  const file = path.join(ctx.home, '.docker/config.json');
  const j = await readJSON(file);
  if (!j?.auths || typeof j.auths !== 'object') return [];
  const hits = [];
  for (const [reg, v] of Object.entries(j.auths)) {
    const a = v && typeof v === 'object' ? (v.auth || v.identitytoken || v.password) : null;
    if (!a || typeof a !== 'string') continue;
    ctx.registerSecret(a);
    try { const dec = Buffer.from(a, 'base64').toString('utf8'); const pw = dec.split(':').slice(1).join(':'); if (pw) ctx.registerSecret(pw); } catch { /* */ }
    hits.push({ reg, a });
  }
  if (!hits.length) return [];
  const out = [macFinding({
    ruleId: 'credential.docker-plaintext-auth',
    title: `Docker registry password${hits.length > 1 ? 's' : ''} stored in plaintext in ${tilde(file, ctx.home)}`,
    category: 'credential', severity: 'medium', file,
    evidence: hits.map((h) => `${h.reg}: auth=${redact(h.a)}`).join(', '),
    fingerprint: hits.length === 1 ? fingerprint(hits[0].a) : undefined,
    why: 'The "auth" field is just base64 of username:password — anyone who can read this file can log in to the registry and push images.',
    steps: ['Set "credsStore": "osxkeychain" (or "desktop") in ~/.docker/config.json, run docker logout and docker login again so the secret moves to the Keychain.'],
  })];
  const p = await permFinding(file, ctx.home, 'Docker credentials');
  if (p) out.push(p);
  return out;
}

async function gitCredentials(ctx) {
  const out = [];
  for (const file of [path.join(ctx.home, '.git-credentials'), path.join(ctx.home, '.config/git/credentials')]) {
    const text = await readText(file);
    if (!text) continue;
    const hosts = [];
    let first = null;
    for (const line of text.split(/\r?\n/)) {
      const m = /^[a-z][a-z0-9+.-]*:\/\/([^:@\s]*):([^@\s]+)@([^/\s]+)/i.exec(line.trim());
      if (!m) continue;
      let pw = m[2];
      try { pw = decodeURIComponent(pw); } catch { /* */ }
      ctx.registerSecret(m[2]); ctx.registerSecret(pw);
      hosts.push(m[3]); first ??= pw;
    }
    if (!hosts.length) continue;
    out.push(macFinding({
      ruleId: 'credential.git-credentials-plaintext',
      title: `${hosts.length} git password/token${hosts.length > 1 ? 's' : ''} stored in plaintext in ${tilde(file, ctx.home)}`,
      category: 'credential', severity: 'high', file,
      evidence: `hosts: ${[...new Set(hosts)].slice(0, 6).join(', ')}`,
      fingerprint: hosts.length === 1 ? fingerprint(first) : undefined,
      why: 'git\'s "store" helper writes tokens unencrypted. A GitHub/GitLab token here usually grants push access to every repository you can reach.',
      steps: [
        'Switch to the Keychain helper: git config --global credential.helper osxkeychain',
        `Revoke the tokens listed for those hosts, delete ${tilde(file, ctx.home)}, and sign in again (gh auth login stores the token in the Keychain).`,
      ],
    }));
    const p = await permFinding(file, ctx.home, 'Stored git credentials', 'high');
    if (p) out.push(p);
  }
  return out;
}

async function gitHelper(ctx) {
  const r = await sys('/usr/bin/git', ['config', '--global', '--get-all', 'credential.helper'], { timeoutMs: 5000, env: { ...process.env, HOME: ctx.home } });
  if (r.code !== 0) return [];
  const helpers = r.stdout.split('\n').map((s) => s.trim()).filter(Boolean);
  if (!helpers.some((h) => /^store(\s|$)/.test(h))) return [];
  return [macFinding({
    ruleId: 'credential.git-helper-store',
    title: 'git is set to save passwords in plaintext (credential.helper=store)',
    category: 'credential', severity: 'medium', file: path.join(ctx.home, '.gitconfig'),
    evidence: `credential.helper = ${helpers.join(', ')}`,
    why: 'With the "store" helper, every HTTPS token you type is written unencrypted to ~/.git-credentials.',
    steps: ['Run: git config --global --unset-all credential.helper store && git config --global credential.helper osxkeychain'],
  })];
}

async function netrc(ctx) {
  const file = path.join(ctx.home, '.netrc');
  const text = await readText(file);
  if (!text) return [];
  const tok = text.split(/\s+/);
  const machines = [];
  let machine = 'default', first = null;
  for (let i = 0; i < tok.length; i++) {
    if (tok[i] === 'machine') machine = tok[i + 1] ?? '?';
    if (tok[i] === 'password' && tok[i + 1] && !isPlaceholder(tok[i + 1])) { ctx.registerSecret(tok[i + 1]); machines.push(machine); first ??= tok[i + 1]; }
  }
  if (!machines.length) return [];
  const out = [macFinding({
    ruleId: 'credential.netrc-password',
    title: `${machines.length} password${machines.length > 1 ? 's' : ''} stored in plaintext in ${tilde(file, ctx.home)}`,
    category: 'credential', severity: 'medium', file,
    evidence: `machines: ${[...new Set(machines)].slice(0, 6).join(', ')}`,
    fingerprint: machines.length === 1 ? fingerprint(first) : undefined,
    why: '~/.netrc holds plaintext passwords/API tokens used by curl, git, heroku and others; infostealers collect it.',
    steps: ['Move these credentials to the Keychain or a password manager CLI (e.g. op read), and delete the entries you no longer need.'],
  })];
  const p = await permFinding(file, ctx.home, '~/.netrc');
  if (p) out.push(p);
  return out;
}

async function kube(ctx) {
  const file = path.join(ctx.home, '.kube/config');
  const text = await readText(file, 4 * 1024 * 1024);
  if (!text) return [];
  const kinds = new Set();
  let n = 0, first = null;
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*(token|client-key-data|password|id-token|refresh-token|access-token):\s*['"]?([^\s'"]+)['"]?\s*$/.exec(line);
    if (!m || isPlaceholder(m[2]) || isReference(m[2])) continue;
    ctx.registerSecret(m[2]); n++; kinds.add(m[1]); first ??= m[2];
  }
  if (!n) return [];
  const prod = [...text.matchAll(/^\s*-?\s*name:\s*(\S*prod\S*)\s*$/gim)].map((m) => m[1]).slice(0, 3);
  const out = [macFinding({
    ruleId: 'credential.kubeconfig-static',
    title: `Static Kubernetes credentials in ${tilde(file, ctx.home)} (${n})`,
    category: 'credential', severity: prod.length ? 'high' : 'medium', file,
    evidence: `${[...kinds].join(', ')}${prod.length ? ` · production-looking contexts: ${prod.join(', ')}` : ''}`,
    fingerprint: n === 1 ? fingerprint(first) : undefined,
    why: 'Bearer tokens and client keys in kubeconfig work from any machine until they are revoked; anyone who copies this file controls those clusters.',
    steps: ['Prefer exec-based, short-lived auth (aws eks get-token, gke-gcloud-auth-plugin, kubelogin) instead of embedded tokens/keys.', 'Rotate any service-account token stored here.'],
  })];
  const p = await permFinding(file, ctx.home, 'Your kubeconfig');
  if (p) out.push(p);
  return out;
}

async function gcloud(ctx) {
  const out = [];
  const base = path.join(ctx.home, '.config/gcloud');
  const files = [path.join(base, 'application_default_credentials.json')];
  for (const ent of await listDir(path.join(base, 'legacy_credentials'))) {
    if (ent.isDirectory()) files.push(path.join(base, 'legacy_credentials', ent.name, 'adc.json'));
  }
  for (const file of files) {
    const j = await readJSON(file);
    if (!j) continue;
    for (const k of ['private_key', 'refresh_token', 'client_secret']) if (typeof j[k] === 'string') ctx.registerSecret(j[k]);
    if (j.type === 'service_account' && j.private_key) {
      out.push(macFinding({
        ruleId: 'credential.gcp-service-account-key',
        title: `Google Cloud service-account private key on disk (${tilde(file, ctx.home)})`,
        category: 'credential', severity: 'high', file,
        evidence: `service account ${j.client_email || '?'}`,
        fingerprint: fingerprint(j.private_key),
        why: 'Service-account JSON keys never expire and work from anywhere. Google recommends not creating them at all.',
        steps: ['Delete the key in the Cloud Console (IAM › Service Accounts › Keys) and use gcloud auth application-default login or workload identity / impersonation instead.'],
      }));
    } else if (j.type === 'authorized_user' && j.refresh_token && file.endsWith('application_default_credentials.json')) {
      out.push(macFinding({
        ruleId: 'credential.gcp-adc-refresh-token',
        title: `Google Cloud application-default refresh token on disk (${tilde(file, ctx.home)})`,
        category: 'credential', severity: 'low', file,
        evidence: `refresh_token ${redact(j.refresh_token)}`,
        why: 'Any program on this Mac can use this refresh token to act as you in Google Cloud. It is normal for gcloud users, but worth revoking when unused.',
        steps: ['When you no longer need it: gcloud auth application-default revoke'],
      }));
    }
    const p = await permFinding(file, ctx.home, 'Google Cloud credentials');
    if (p) out.push(p);
  }
  return out;
}

/** Simple token files written by other CLIs. */
const TOKEN_FILES = [
  { rel: '.config/gh/hosts.yml', label: 'GitHub CLI token', re: /oauth_token:\s*(\S+)/g, why: 'The GitHub CLI normally keeps its token in the Keychain; a token in hosts.yml is plaintext and usually has full repo scope.', steps: ['Run: gh auth logout && gh auth login (it stores the token in the Keychain by default).'] },
  { rel: '.cargo/credentials.toml', label: 'crates.io token', re: /token\s*=\s*"([^"]+)"/g, why: 'A crates.io token lets someone publish malicious versions of your crates.', steps: ['Use cargo login with the macOS Keychain credential provider (global-credential-providers = ["cargo:macos-keychain"]) and remove the token line.'] },
  { rel: '.cargo/credentials', label: 'crates.io token', re: /token\s*=\s*"([^"]+)"/g, why: 'A crates.io token lets someone publish malicious versions of your crates.', steps: ['Use the cargo:macos-keychain credential provider and remove this file.'] },
  { rel: '.gem/credentials', label: 'RubyGems API key', re: /:rubygems_api_key:\s*(\S+)/g, why: 'A RubyGems key lets someone publish malicious versions of your gems.', steps: ['Rotate the key on rubygems.org, enable MFA for publishing, and prefer GEM_HOST_API_KEY from a secret manager.'] },
  { rel: '.terraform.d/credentials.tfrc.json', label: 'Terraform Cloud token', re: /"token"\s*:\s*"([^"]+)"/g, why: 'A Terraform Cloud token can read state (which often contains secrets) and apply infrastructure changes.', steps: ['Use a credentials helper or TF_TOKEN_* environment variables from a secret manager, and rotate the token.'] },
  { rel: '.config/stripe/config.toml', label: 'Stripe CLI key', re: /(?:live_mode_api_key|test_mode_api_key)\s*=\s*['"]([^'"]+)['"]/g, why: 'The Stripe CLI stores restricted API keys here; a live-mode key can move money or read customer data.', steps: ['Run stripe logout when not needed and rotate the key in the Stripe dashboard.'] },
  { rel: '.supabase/access-token', label: 'Supabase access token', re: /^\s*(\S{20,})\s*$/gm, why: 'A Supabase personal access token can manage every project in your organisation.', steps: ['Run supabase logout, revoke the token in the dashboard, and log in again only when needed.'] },
  { rel: 'Library/Application Support/com.vercel.cli/auth.json', label: 'Vercel CLI token', re: /"token"\s*:\s*"([^"]+)"/g, why: 'A Vercel token can read environment variables (secrets) of your deployments and deploy code.', steps: ['Run vercel logout when not needed and revoke the token in your Vercel account settings.'] },
  { rel: '.config/configstore/firebase-tools.json', label: 'Firebase CLI refresh token', re: /"refresh_token"\s*:\s*"([^"]+)"/g, why: 'The Firebase CLI refresh token grants access to all your Firebase projects.', steps: ['Run firebase logout when not needed.'] },
  { rel: '.m2/settings.xml', label: 'Maven repository password', re: /<password>([^<{][^<]*)<\/password>/g, why: 'Plaintext Maven passwords can be used to publish artifacts or read private repositories.', steps: ['Encrypt them with mvn --encrypt-password (settings-security.xml) or use environment variables.'] },
];

async function tokenFiles(ctx) {
  const out = [];
  for (const t of TOKEN_FILES) {
    const file = path.join(ctx.home, t.rel);
    const text = await readText(file);
    if (!text) continue;
    const vals = [...text.matchAll(t.re)].map((m) => m[1]).filter((v) => v && v.length >= 8 && !isPlaceholder(v) && !isReference(v));
    if (!vals.length) continue;
    vals.forEach((v) => ctx.registerSecret(v));
    const live = t.label === 'Stripe CLI key' && vals.some((v) => /^(sk|rk)_live_/.test(v));
    out.push(macFinding({
      ruleId: 'credential.cli-token-file',
      title: `${t.label} stored in plaintext in ${tilde(file, ctx.home)}`,
      category: 'credential', severity: live ? 'high' : 'medium', file, detail: t.label,
      evidence: vals.slice(0, 3).map(redact).join(', '),
      fingerprint: vals.length === 1 ? fingerprint(vals[0]) : undefined,
      why: t.why, steps: t.steps,
    }));
    const p = await permFinding(file, ctx.home, `Your ${t.label}`);
    if (p) out.push(p);
  }
  return out;
}

// ---------------------------------------------------------------------------
// SSH keys and stray key files
// ---------------------------------------------------------------------------

/**
 * Classify a private-key file without ever surfacing its contents.
 * @returns {{kind: 'openssh'|'pem'|'pkcs8'|'ppk'|'pkcs12', encrypted: boolean|null, text?: string}|null}
 */
function classifyKey(buf, name) {
  if (!buf) return null;
  if (/\.(p12|pfx)$/i.test(name)) return buf.length > 0 && buf[0] === 0x30 ? { kind: 'pkcs12', encrypted: true } : null;
  const text = buf.toString('latin1');
  if (text.startsWith('PuTTY-User-Key-File-')) return { kind: 'ppk', encrypted: !/^Encryption:\s*none\s*$/m.test(text), text };
  const m = /-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----([\s\S]*?)-----END/.exec(text);
  if (!m) return null;
  const label = m[1].trim();
  if (label === 'OPENSSH') {
    let encrypted = null;
    try {
      const raw = Buffer.from(m[2].replace(/\s+/g, ''), 'base64');
      const magic = 'openssh-key-v1\0';
      if (raw.subarray(0, magic.length).toString('latin1') === magic) {
        const len = raw.readUInt32BE(magic.length);
        const cipher = raw.subarray(magic.length + 4, magic.length + 4 + len).toString('latin1');
        encrypted = cipher !== 'none';
      }
    } catch { /* */ }
    return { kind: 'openssh', encrypted, text: m[0] };
  }
  if (label === 'ENCRYPTED') return { kind: 'pkcs8', encrypted: true, text: m[0] };
  if (label === '') return { kind: 'pkcs8', encrypted: false, text: m[0] };
  return { kind: 'pem', encrypted: /Proc-Type:\s*4,ENCRYPTED/.test(m[2]) || /DEK-Info:/.test(m[2]), text: m[0] };
}

async function ssh(ctx) {
  const out = [];
  const dir = path.join(ctx.home, '.ssh');
  const dm = await modeBits(dir);
  if (dm == null) return out;
  if ((dm & 0o077) !== 0) {
    out.push(macFinding({
      ruleId: 'credential.ssh-dir-permissions',
      title: `~/.ssh is accessible by other users (mode ${octal(dm)})`,
      category: 'credential', severity: 'medium', file: dir,
      evidence: `mode ${octal(dm)}, expected 700`,
      why: 'Other accounts on this Mac can list (and possibly read or plant files in) your SSH folder.',
      steps: [`Run: chmod 700 "${dir}"`],
      action: chmodAction(dir, '700'),
    }));
  }
  for (const ent of await listDir(dir)) {
    if (!ent.isFile() || /\.(pub|old|bak)$|^(known_hosts|config|authorized_keys|environment)/.test(ent.name) || ent.name.startsWith('.')) continue;
    const file = path.join(dir, ent.name);
    const key = classifyKey(await readHead(file, 64 * 1024), ent.name);
    if (!key) continue;
    if (key.text) ctx.registerSecret(key.text);
    const m = await modeBits(file);
    if (loose(m)) {
      out.push(macFinding({
        ruleId: 'credential.ssh-key-permissions',
        title: `SSH private key ${tilde(file, ctx.home)} is readable by other users (mode ${octal(m)})`,
        category: 'credential', severity: 'high', file,
        evidence: `mode ${octal(m)}, expected 600`,
        why: 'Anyone with an account on this Mac can copy this private key and log in wherever it is authorised. ssh itself refuses to use keys with these permissions.',
        steps: [`Run: chmod 600 "${file}"`],
        action: chmodAction(file, '600'),
      }));
    }
    if (key.encrypted === false) {
      out.push(macFinding({
        ruleId: 'credential.ssh-key-no-passphrase',
        title: `SSH private key without a passphrase: ${tilde(file, ctx.home)}`,
        category: 'credential', severity: 'medium', file,
        evidence: `${key.kind} key, not encrypted`,
        why: 'An unencrypted private key works for whoever copies the file — infostealers grab ~/.ssh wholesale. A passphrase (stored in the Keychain) makes a stolen copy useless.',
        steps: [
          `Add a passphrase: ssh-keygen -p -f "${file}"`,
          'Let macOS remember it: add "UseKeychain yes" and "AddKeysToAgent yes" under "Host *" in ~/.ssh/config, then ssh-add --apple-use-keychain once.',
        ],
      }));
    }
  }
  return out;
}

const STRAY_EXT_RE = /\.(pem|key|p12|pfx|ppk)$/i;
const STRAY_NAME_RE = /^id_(rsa|dsa|ecdsa|ed25519)(_[\w-]+)?$/;

/** Look for private keys lying in a folder (depth 0..maxDepth). Exported for tests. */
export async function findStrayKeys(dir, maxDepth = 1, limit = 3000) {
  const found = [];
  let seen = 0;
  async function rec(d, depth) {
    for (const ent of await listDir(d)) {
      if (++seen > limit) return;
      if (ent.name.startsWith('.') || ent.isSymbolicLink()) continue;
      const p = path.join(d, ent.name);
      if (ent.isDirectory()) {
        if (depth < maxDepth && !/\.(app|bundle|framework|photoslibrary|key)$/i.test(ent.name) && ent.name !== 'node_modules') await rec(p, depth + 1);
        continue;
      }
      if (!ent.isFile() || !(STRAY_EXT_RE.test(ent.name) || STRAY_NAME_RE.test(ent.name))) continue;
      const key = classifyKey(await readHead(p, 64 * 1024), ent.name);
      if (key) found.push({ file: p, ...key });
    }
  }
  await rec(dir, 0);
  return found;
}

async function strayKeys(ctx) {
  const out = [];
  const roots = [{ dir: ctx.home, depth: 0 }];
  if (await mayTouchProtected(ctx)) for (const d of ['Downloads', 'Desktop', 'Documents']) roots.push({ dir: path.join(ctx.home, d), depth: 1 });
  else ctx.log('Stray key search skipped Downloads/Desktop/Documents (needs Full Disk Access to avoid a macOS permission prompt).');
  for (const r of roots) {
    for (const k of await findStrayKeys(r.dir, r.depth)) {
      if (k.text) ctx.registerSecret(k.text);
      const where = tilde(path.dirname(k.file), ctx.home);
      const unenc = k.encrypted === false;
      out.push(macFinding({
        ruleId: k.kind === 'pkcs12' ? 'credential.stray-pkcs12' : 'credential.stray-private-key',
        title: k.kind === 'pkcs12' ? `Certificate bundle with a private key in ${where}: ${path.basename(k.file)}`
          : `${unenc ? 'Unencrypted private key' : 'Private key'} lying in ${where}: ${path.basename(k.file)}`,
        category: 'credential', severity: unenc ? 'high' : 'low', file: k.file,
        evidence: `${k.kind}${k.encrypted === true ? ', password-protected' : k.encrypted === false ? ', not encrypted' : ''}`,
        why: `Keys in ${where} are easy to forget, get synced to iCloud or backups, and are among the first things infostealers collect.`,
        steps: [
          `If you still need it, move it somewhere private: mkdir -p ~/.ssh/keys && mv "${k.file}" ~/.ssh/keys/ && chmod 600 ~/.ssh/keys/${path.basename(k.file)}`,
          'If you do not, delete it — and revoke the key wherever it was used (server authorized_keys, cloud console).',
        ],
        action: loose(await modeBits(k.file)) ? chmodAction(k.file, '600') : undefined,
      }));
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Shell history and rc files
// ---------------------------------------------------------------------------

const HISTORY_FILES = ['.zsh_history', '.bash_history', '.local/share/fish/fish_history', '.python_history', '.node_repl_history', '.psql_history', '.mysql_history', '.sh_history', '.sqlite_history', '.rediscli_history', '.irb_history'];

/** zsh "metafies" bytes >= 0x80 as 0x83, byte ^ 0x20. */
function unmetafy(buf) {
  if (!buf.includes(0x83)) return buf.toString('utf8');
  const out = Buffer.alloc(buf.length);
  let j = 0;
  for (let i = 0; i < buf.length; i++) out[j++] = buf[i] === 0x83 && i + 1 < buf.length ? buf[++i] ^ 0x20 : buf[i];
  return out.subarray(0, j).toString('utf8');
}

const STRONG_RULES = new Set(['aws-access-key', 'github-token', 'gitlab-token', 'slack-token', 'slack-webhook', 'anthropic-key', 'openai-key', 'stripe-key', 'google-api-key', 'google-oauth', 'npm-token', 'pypi-token', 'huggingface-token', 'sendgrid-key', 'groq-key', 'auth-header', 'url-credentials', 'jwt']);

/**
 * Scan text lines for secrets. Exported for tests.
 * @returns {{lines: number, values: Set<string>, strong: boolean, examples: string[]}}
 */
export function scanLinesForSecrets(text, register = () => {}, { fishFormat = false } = {}) {
  const values = new Set();
  const examples = [];
  let lines = 0, strong = false, n = 0;
  for (let raw of text.split('\n')) {
    n++;
    if (!raw) continue;
    let line = raw.replace(/^: \d+:\d+;/, '');
    if (fishFormat) { if (!/^- cmd: /.test(line)) continue; line = line.slice(7); }
    if (line.length > 4000) line = line.slice(0, 4000);
    const hits = findLineSecrets(line);
    if (!hits.length) continue;
    lines++;
    for (const h of hits) { values.add(h.value); register(h.value); if (STRONG_RULES.has(h.rule)) strong = true; }
    if (examples.length < 3) examples.push(`line ${n}: ${maskLine(line.trim(), register, 110)}`);
  }
  return { lines, values, strong, examples };
}

async function histories(ctx) {
  const out = [];
  for (const rel of HISTORY_FILES) {
    const file = path.join(ctx.home, rel);
    let buf;
    try {
      const st = await fs.stat(file);
      if (!st.isFile()) continue;
      const fh = await fs.open(file, 'r');
      const len = Math.min(st.size, 16 * 1024 * 1024);
      buf = Buffer.alloc(len);
      await fh.read(buf, 0, len, st.size - len);
      await fh.close();
    } catch { continue; }
    const text = rel === '.zsh_history' ? unmetafy(buf) : buf.toString('utf8');
    const r = scanLinesForSecrets(text, ctx.registerSecret, { fishFormat: rel.endsWith('fish_history') });
    if (r.values.size) {
      const shellName = rel.includes('zsh') ? 'zsh' : rel.includes('bash') ? 'bash' : rel.includes('fish') ? 'fish' : path.basename(rel).replace(/^\.|_history$/g, '');
      out.push(macFinding({
        ruleId: 'credential.shell-history-secret',
        title: `${r.values.size} secret${r.values.size > 1 ? 's' : ''} in ${shellName} history (${tilde(file, ctx.home)}, ${r.lines} line${r.lines > 1 ? 's' : ''})`,
        category: 'credential', severity: r.strong ? 'high' : 'medium', confidence: r.strong ? 'confirmed' : 'likely', file,
        evidence: r.examples.join(' · '),
        action: ['.zsh_history', '.bash_history', '.sh_history'].includes(rel)
          ? { kind: 'history-scrub', params: { file }, label: `Remove ${r.lines === 1 ? 'that line' : `those ${r.lines} lines`} from ${shellName} history` } : undefined,
        fingerprint: r.values.size === 1 ? fingerprint([...r.values][0]) : undefined,
        why: 'Commands you typed with keys or passwords in them are saved in plaintext history files, which infostealers and anyone with access to your account can read — long after you forgot about them.',
        steps: [
          'Rotate the exposed keys/passwords first (they may already have been copied).',
          `Then remove those lines: close other terminals, edit ${tilde(file, ctx.home)} in a text editor and delete them${shellName === 'zsh' ? ' (or run: fc -p to start a fresh history after cleaning)' : ''}.`,
          shellName === 'zsh' ? 'In future: add "setopt HIST_IGNORE_SPACE" to ~/.zshrc and start secret-bearing commands with a space; or use a password manager CLI instead of pasting keys.'
            : 'In future: export HISTCONTROL=ignorespace and start secret-bearing commands with a space; or use a password manager CLI instead of pasting keys.',
        ],
      }));
    }
    const p = await permFinding(file, ctx.home, 'Shell history', 'medium');
    if (p) out.push(p);
  }
  return out;
}

const RC_FILES = ['.zshrc', '.zprofile', '.zshenv', '.zlogin', '.bash_profile', '.bashrc', '.profile', '.config/fish/config.fish', '.envrc'];

async function rcSecrets(ctx) {
  const out = [];
  for (const rel of RC_FILES) {
    const file = path.join(ctx.home, rel);
    const text = await readText(file);
    if (!text) continue;
    const r = scanLinesForSecrets(text.split('\n').filter((l) => !/^\s*#/.test(l)).join('\n'), ctx.registerSecret);
    if (!r.values.size) continue;
    out.push(macFinding({
      ruleId: 'credential.rc-file-secret',
      title: `${r.values.size} secret${r.values.size > 1 ? 's' : ''} hard-coded in ${tilde(file, ctx.home)}`,
      category: 'credential', severity: r.strong ? 'high' : 'medium', confidence: r.strong ? 'confirmed' : 'likely', file,
      evidence: r.examples.join(' · ').replace(/line \d+: /g, ''),
      fingerprint: r.values.size === 1 ? fingerprint([...r.values][0]) : undefined,
      why: 'Keys exported from your shell startup file are visible to every program you start from a terminal (including npm install scripts and AI agents), and the file gets copied into dotfile repos and backups.',
      steps: [
        'Move the values into the Keychain and load them on demand, e.g. export OPENAI_API_KEY="$(security find-generic-password -s openai -w)".',
        'If this file was ever committed to a dotfiles repo, rotate the keys.',
      ],
    }));
  }
  return out;
}

// ---------------------------------------------------------------------------
// AI agents and MCP configs
// ---------------------------------------------------------------------------

/** @returns {{key: string, value: string}[]} literal secrets in an MCP server definition */
function serverSecrets(srv) {
  const hits = [];
  if (!srv || typeof srv !== 'object') return hits;
  for (const field of ['env', 'headers', 'requestInit']) {
    let obj = srv[field];
    if (field === 'requestInit') obj = srv.requestInit?.headers;
    if (!obj || typeof obj !== 'object') continue;
    for (const [k, v] of Object.entries(obj)) {
      if (typeof v !== 'string') continue;
      const s = literalSecret(k, v);
      if (s) hits.push({ key: `${field === 'requestInit' ? 'headers' : field}.${k}`, value: s });
    }
  }
  if (Array.isArray(srv.args)) {
    const joined = srv.args.map(String).join(' ');
    for (const h of findLineSecrets(joined)) hits.push({ key: 'args', value: h.value });
    srv.args.forEach((a, i) => {
      const prev = String(srv.args[i - 1] ?? '');
      if (/^--?(api[-_]?key|token|access[-_]?token|secret|password|auth)$/i.test(prev)) { const s = literalSecret('token', String(a)); if (s && !hits.some((h) => h.value === s)) hits.push({ key: `args ${prev}`, value: s }); }
    });
  }
  for (const f of ['url', 'serverUrl', 'httpUrl']) {
    if (typeof srv[f] !== 'string') continue;
    try {
      const u = new URL(srv[f]);
      if (u.password) hits.push({ key: `${f} password`, value: decodeURIComponent(u.password) });
      for (const [k, v] of u.searchParams) if (/^(api[_-]?key|key|token|access[_-]?token|auth|secret)$/i.test(k) && literalSecret('token', v)) hits.push({ key: `${f} ?${k}=`, value: v });
    } catch { /* */ }
  }
  return hits;
}

/** npx/uvx/bunx/pnpm dlx without a pinned version. Returns the package spec or null. */
function unpinnedPackage(srv) {
  if (!srv || typeof srv.command !== 'string') return null;
  const cmd = path.basename(srv.command);
  const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
  let rest = args;
  if (cmd === 'pnpm' || cmd === 'yarn') { if (args[0] !== 'dlx') return null; rest = args.slice(1); }
  else if (!['npx', 'uvx', 'bunx'].includes(cmd)) return null;
  let pkg = null;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === '--package' || a === '-p' || a === '--from') { pkg = rest[i + 1]; break; }
    if (a.startsWith('--package=') || a.startsWith('--from=')) { pkg = a.split('=')[1]; break; }
    if (a.startsWith('-')) continue;
    pkg = a; break;
  }
  if (!pkg) return null;
  if (cmd === 'uvx') return /==|@\d/.test(pkg) ? null : pkg;
  const at = pkg.lastIndexOf('@');
  const ver = at > 0 ? pkg.slice(at + 1) : '';
  return !ver || /^(latest|next|beta|canary|\*)$/.test(ver) || /^[\^~><]/.test(ver) ? pkg : null;
}

function agentFindings(ctx, file, servers, scopeLabel, out, unpinned, projectKey) {
  for (const [name, srv] of Object.entries(servers || {})) {
    const hits = serverSecrets(srv);
    if (hits.length) {
      hits.forEach((h) => ctx.registerSecret(h.value));
      const fixable = mcpFixable(path.relative(ctx.home, file), srv, hits);
      out.push(macFinding({
        ruleId: 'agent.mcp-plaintext-token',
        title: `MCP server "${name}" has ${hits.length > 1 ? `${hits.length} plaintext secrets` : 'a plaintext secret'} in ${tilde(file, ctx.home)}${scopeLabel ? ` (${scopeLabel})` : ''}`,
        category: 'agent', severity: 'high', file,
        detail: `${scopeLabel ? scopeLabel + ' ' : ''}mcp ${name}`,
        extra: hits.map((h) => h.key).join(','),
        evidence: hits.slice(0, 4).map((h) => `${h.key} = ${redact(h.value)}`).join(' · '),
        fingerprint: hits.length === 1 ? fingerprint(hits[0].value) : undefined,
        why: 'AI-agent config files are read by many tools and often synced or shared; a literal token here is exposed to every extension, agent and infostealer that reads the file.',
        action: fixable && ctx.platform !== 'win32'
          ? { kind: 'mcp-keychain', params: { file, server: name, ...(projectKey ? { project: projectKey } : {}) }, label: `Move ${hits.length > 1 ? 'the tokens' : 'the token'} to the Keychain` } : undefined,
        steps: [
          `Store the token in the Keychain: security add-generic-password -s mcp-${name} -a "$USER" -w   (paste it at the prompt)`,
          `Reference it instead of the literal value, e.g. "env": {"TOKEN": "\${TOKEN}"} and start the client from a shell that exports TOKEN="$(security find-generic-password -s mcp-${name} -w)".`,
          'Rotate the token if this file was ever shared, committed or backed up.',
        ],
      }));
    }
    const pkg = unpinnedPackage(srv);
    if (pkg) unpinned.push(`${name} (${pkg})`);
  }
}

function claudeSettings(ctx, file, j, out) {
  if (!j || typeof j !== 'object') return;
  const perms = j.permissions || {};
  if (perms.defaultMode === 'bypassPermissions' || j.skipDangerousModePermissionPrompt === true) {
    out.push(macFinding({
      ruleId: 'agent.bypass-permissions',
      title: `Claude Code runs without permission prompts by default (${tilde(file, ctx.home)})`,
      category: 'agent', severity: 'medium', file,
      detail: perms.defaultMode === 'bypassPermissions' ? 'defaultMode' : 'skipDangerousModePermissionPrompt',
      evidence: [perms.defaultMode === 'bypassPermissions' && 'permissions.defaultMode = "bypassPermissions"', j.skipDangerousModePermissionPrompt === true && 'skipDangerousModePermissionPrompt = true'].filter(Boolean).join(', '),
      why: 'In bypass mode the agent can run any shell command and edit any file without asking. A prompt injection in a web page, issue or dependency can then act with your full user rights.',
      steps: ['Remove "defaultMode": "bypassPermissions" (and skipDangerousModePermissionPrompt) from this settings file; allow specific commands with permissions.allow instead.'],
    }));
  }
  const allow = Array.isArray(perms.allow) ? perms.allow : [];
  const wild = allow.filter((a) => a === 'Bash' || a === 'Bash(*)' || a === 'Bash(*:*)');
  if (wild.length) {
    out.push(macFinding({
      ruleId: 'agent.wildcard-bash',
      title: `Claude Code may run any shell command without asking (${tilde(file, ctx.home)})`,
      category: 'agent', severity: 'low', file, detail: 'allow Bash(*)',
      evidence: `permissions.allow contains ${wild.join(', ')}`,
      why: 'A wildcard Bash rule removes the confirmation step for every command, so prompt-injected instructions run straight away.',
      steps: ['Replace the wildcard with the specific commands you use, e.g. "Bash(npm run test:*)", "Bash(git status)".'],
    }));
  }
  if (j.env && typeof j.env === 'object') {
    const hits = Object.entries(j.env).map(([k, v]) => ({ key: k, value: typeof v === 'string' ? literalSecret(k, v) : null })).filter((h) => h.value);
    if (hits.length) {
      hits.forEach((h) => ctx.registerSecret(h.value));
      out.push(macFinding({
        ruleId: 'agent.settings-env-secret',
        title: `${hits.length} plaintext secret${hits.length > 1 ? 's' : ''} in the "env" block of ${tilde(file, ctx.home)}`,
        category: 'agent', severity: 'high', file, detail: 'env', extra: hits.map((h) => h.key).join(','),
        evidence: hits.slice(0, 4).map((h) => `env.${h.key} = ${redact(h.value)}`).join(' · '),
        fingerprint: hits.length === 1 ? fingerprint(hits[0].value) : undefined,
        why: 'Values in the settings "env" block are passed to every command and tool the agent runs, and the file is easy to share or commit by accident.',
        steps: ['Move the values to the Keychain and export them from your shell (or use apiKeyHelper), then delete them from this file.'],
      }));
    }
  }
}

async function agents(ctx) {
  const out = [];
  const h = (rel) => path.join(ctx.home, rel);
  // ~/.claude.json: user + per-project MCP servers, plus legacy primaryApiKey.
  const unpinnedByFile = new Map();
  const note = (file) => { if (!unpinnedByFile.has(file)) unpinnedByFile.set(file, []); return unpinnedByFile.get(file); };

  const cj = await readJSON(h('.claude.json'), 32 * 1024 * 1024);
  if (cj && typeof cj === 'object') {
    const file = h('.claude.json');
    agentFindings(ctx, file, cj.mcpServers, '', out, note(file));
    for (const [proj, pv] of Object.entries(cj.projects || {})) {
      if (pv && typeof pv === 'object' && pv.mcpServers && Object.keys(pv.mcpServers).length) agentFindings(ctx, file, pv.mcpServers, `project ${tilde(proj, ctx.home)}`, out, note(file), proj);
    }
    for (const [k, v] of Object.entries(cj)) {
      if (typeof v !== 'string' || !/(api_?key|token|secret|password)$/i.test(k)) continue;
      const s = literalSecret(k, v);
      if (!s) continue;
      ctx.registerSecret(s);
      out.push(macFinding({
        ruleId: 'agent.claude-json-api-key', title: `API key stored in plaintext in ~/.claude.json (${k})`,
        category: 'agent', severity: 'high', file, detail: k, evidence: `${k} = ${redact(s)}`, fingerprint: fingerprint(s),
        why: 'Older Claude Code versions saved the API key here instead of the Keychain; any process that reads your home folder gets it.',
        steps: ['Run claude /logout, then log in again (current versions use the Keychain), and rotate the key in the Anthropic console.'],
      }));
    }
  }
  for (const rel of ['.claude/settings.json', '.claude/settings.local.json']) {
    const j = parseJSONC(await readText(h(rel)));
    claudeSettings(ctx, h(rel), j, out);
    if (j?.mcpServers) agentFindings(ctx, h(rel), j.mcpServers, '', out, note(h(rel)));
  }
  const mcpFiles = [
    { rel: 'Library/Application Support/Claude/claude_desktop_config.json', key: 'mcpServers' },
    { rel: '.cursor/mcp.json', key: 'mcpServers' },
    { rel: '.codeium/windsurf/mcp_config.json', key: 'mcpServers' },
    { rel: '.gemini/settings.json', key: 'mcpServers' },
    { rel: 'Library/Application Support/Code/User/mcp.json', key: 'servers' },
    { rel: 'Library/Application Support/Code/User/settings.json', key: 'mcp.servers' },
    { rel: 'Library/Application Support/Cursor/User/settings.json', key: 'mcp.servers' },
    { rel: 'Library/Application Support/Windsurf/User/settings.json', key: 'mcp.servers' },
  ];
  for (const f of mcpFiles) {
    const file = h(f.rel);
    const j = parseJSONC(await readText(file, 8 * 1024 * 1024));
    if (!j) continue;
    const servers = f.key === 'mcp.servers' ? (j.mcp?.servers ?? j['mcp.servers']) : j[f.key];
    if (servers && typeof servers === 'object') agentFindings(ctx, file, servers, '', out, note(file));
  }
  for (const [file, list] of unpinnedByFile) {
    if (!list.length) continue;
    out.push(macFinding({
      ruleId: 'agent.mcp-unpinned-package',
      title: `${list.length} MCP server${list.length > 1 ? 's' : ''} in ${tilde(file, ctx.home)} run${list.length > 1 ? '' : 's'} an unpinned package`,
      category: 'agent', severity: 'low', file, detail: 'unpinned', extra: list.join(','),
      evidence: list.slice(0, 6).join(', '),
      why: '"npx -y package" downloads and runs whatever version is latest each time the agent starts. If the package or its maintainer account is compromised, malicious code runs on your Mac with access to your tokens.',
      steps: ['Pin an exact version, e.g. "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"], and update it deliberately.'],
    }));
  }
  // Loose permissions on agent configs that hold secrets.
  for (const file of new Set(out.filter((f) => f.ruleId === 'agent.mcp-plaintext-token' || f.ruleId === 'agent.settings-env-secret').map((f) => f.location?.file).filter(Boolean))) {
    const p = await permFinding(file, ctx.home, 'This agent config (it holds tokens)');
    if (p) out.push(p);
  }
  return out;
}

/** @type {import('../../core/types.js').MacScanner} */
export default {
  id: 'credentials',
  title: 'Credentials on disk',
  scope: 'mac',
  async run(ctx) {
    const parts = await Promise.all([
      aws(ctx), npmrc(ctx), pypirc(ctx), docker(ctx), gitCredentials(ctx), gitHelper(ctx), netrc(ctx), kube(ctx), gcloud(ctx),
      tokenFiles(ctx), ssh(ctx), strayKeys(ctx), histories(ctx), rcSecrets(ctx), agents(ctx),
    ].map((p) => p.catch((e) => { ctx.log(`credentials: ${e?.message || e}`); return []; })));
    const all = parts.flat().filter(Boolean);
    // De-duplicate identical permission findings (same file reported by two checks).
    const seen = new Set();
    return all.filter((f) => (seen.has(f.id) ? false : (seen.add(f.id), true)));
  },
};

export { classifyKey, unpinnedPackage, serverSecrets };
