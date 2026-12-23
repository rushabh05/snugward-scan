// Where a leaked key actually is, and how bad that makes it. The same key is a small problem in a folder that
// was never committed and a big one on a public GitHub repo, so a finding's severity (and the score) follow
// its exposure:
//   local      only on this Mac: not a git repo, not committed, or a line that isn't committed yet → at most medium
//   committed  in this Mac's git history but on no remote branch yet (the next push publishes it) → at most high
//   pushed     on a remote branch (private, or visibility unknown)                                → unchanged
//   public     on a public GitHub repository                                                       → critical when it looks real
// Only git metadata is read (ls-files, check-ignore, blame, log, for-each-ref, remote). With online checks on,
// GitHub's public API is asked whether the *repository* is public: never a file, a path or a key.
import { git } from './exec.js';
import { repoVisibility } from './repo-visibility.js';

/** Env Doctor rules that are about a key leaving the Mac (the secret scanner's rules all are). */
const ENV_RULES = new Set(['env.example-real-value', 'env.tracked', 'env.in-history']);
const ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const rank = (s) => { const i = ORDER.indexOf(s); return i < 0 ? 4 : i; };
const ZERO_SHA = /^0{40}$/;
/** Tags that mean "probably not a real, private key": exposure never raises these. */
const NOT_REAL = ['test-fixture', 'public-by-design', 'local-dev', 'default-password', 'no-secrets'];

/** Does exposure apply to this finding? A key in a project file. */
export function appliesTo(f) {
  return Boolean(f && typeof f.target === 'string' && f.target !== 'mac' && f.target !== 'multi'
    && (f.category === 'secret' || ENV_RULES.has(f.ruleId)) && typeof f.location?.file === 'string' && f.location.file);
}

/**
 * owner/repo for a github.com remote URL (https, ssh or scp-style), else null.
 * @param {string} url
 */
export function githubSlug(url) {
  const m = /^(?:https?:\/\/(?:[^@/]+@)?|ssh:\/\/git@|git@)github\.com[:/]([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/i.exec(String(url || '').trim());
  return m ? `${m[1]}/${m[2]}` : null;
}

/** A short host label for a remote URL: "github.com", "gitlab.com", … or "a remote". */
export function remoteHost(url) {
  const s = String(url || '').trim();
  const m = /^[a-z+]+:\/\/(?:[^@/]+@)?([^/:]+)/i.exec(s) || /^[^@\s]+@([^:]+):/.exec(s);
  return m ? m[1].toLowerCase() : 'a remote';
}

/**
 * The new severity for a finding at an exposure level (exported for tests).
 * @param {import('./types.js').Finding} f @param {'local'|'committed'|'pushed'|'public'} level
 */
export function severityFor(f, level) {
  const sev = f.severity;
  if (rank(sev) >= rank('low')) return sev; // low and info stay where the scanner put them
  if (level === 'local') return rank(sev) < rank('medium') ? 'medium' : sev;
  if (level === 'committed') return sev === 'critical' ? 'high' : sev;
  if (level === 'public') {
    const real = !(f.tags || []).some((t) => NOT_REAL.includes(t)) && f.confidence !== 'possible';
    return real ? 'critical' : sev;
  }
  return sev;
}

const LABELS = {
  'not-git': { level: 'local', label: 'Only on this Mac', note: 'This folder isn’t a git repository, so the file hasn’t been committed or pushed anywhere.' },
  ignored: { level: 'local', label: 'Only on this Mac', note: 'git ignores this file, so it isn’t committed.' },
  untracked: { level: 'local', label: 'Not committed yet', note: 'git doesn’t ignore this file, so the next “git add .” would commit it. Move the key out before that.' },
  uncommitted: { level: 'local', label: 'Not committed yet', note: 'This line is a change you haven’t committed, so it hasn’t left this Mac.' },
  'no-remote': { level: 'committed', label: 'Committed, no remote', note: 'It’s in this repository’s history, but the repository has no remote, so it hasn’t been pushed anywhere.' },
  unpushed: { level: 'committed', label: 'Committed, not pushed', note: 'It’s in a commit that isn’t on any remote branch yet. Remove it before you push; once pushed it stays in history.' },
};

/**
 * Add `exposure` to each finding it applies to, and adjust its severity. Mutates the findings.
 * @param {import('./types.js').Finding[]} findings
 * @param {import('./types.js').Project[]} projects
 * @param {{online?: boolean, fetch?: typeof fetch, gitRun?: typeof git, log?: (m: string) => void}} [opts]
 */
export async function applyExposure(findings, projects, opts = {}) {
  const run = opts.gitRun || git;
  const byPath = new Map((projects || []).map((p) => [p.path, p]));
  const repos = new Map();     // project path -> Promise<repo info>
  const visibility = new Map(); // owner/repo -> Promise<'public'|'private'|null>

  const repoInfo = (p) => {
    if (!repos.has(p.path)) repos.set(p.path, (async () => {
      const [ls, rem] = await Promise.all([
        run(['-C', p.path, 'ls-files', '-z'], { timeoutMs: 30000 }),
        run(['-C', p.path, 'remote', '-v'], { timeoutMs: 5000 }),
      ]);
      const urls = rem.code === 0 ? [...new Set(rem.stdout.split('\n').map((l) => l.split(/\s+/)[1]).filter(Boolean))] : [];
      return { tracked: new Set(ls.code === 0 ? ls.stdout.split('\0').filter(Boolean) : []), urls };
    })());
    return repos.get(p.path);
  };

  const isPublic = (slug) => {
    if (!opts.online || !slug) return Promise.resolve(null);
    if (!visibility.has(slug)) visibility.set(slug, repoVisibility(slug, opts.fetch));
    return visibility.get(slug);
  };

  /** Is this commit on any remote branch? The first remote ref that contains it, or ''. */
  const onRemote = async (dir, sha) => {
    if (!/^[0-9a-f]{7,40}$/i.test(sha)) return '';
    const r = await run(['-C', dir, 'for-each-ref', '--count=1', '--format=%(refname)', '--contains', sha, 'refs/remotes'], { timeoutMs: 10000 });
    return r.code === 0 ? r.stdout.trim() : '';
  };

  async function classify(f) {
    const p = byPath.get(f.target);
    if (!p) return null;
    if (!p.isGit) return LABELS['not-git'];
    const info = await repoInfo(p);
    const file = f.location.file;
    const fromHistory = /^commit [0-9a-f]{7,40}$/i.test(f.location.detail || '');
    let sha = fromHistory ? f.location.detail.slice(7) : '';
    if (!fromHistory) {
      if (!info.tracked.has(file)) {
        const ig = await run(['-C', p.path, 'check-ignore', '-q', '--', file], { timeoutMs: 5000 });
        return ig.code === 0 ? LABELS.ignored : LABELS.untracked;
      }
      if (f.location.line) {
        // --porcelain's first word is the commit that last touched the line; all zeros = not committed yet
        const b = await run(['-C', p.path, 'blame', '--porcelain', '-L', `${f.location.line},${f.location.line}`, '--', file], { timeoutMs: 15000 });
        sha = b.code === 0 ? b.stdout.split(/\s/, 1)[0] : '';
        if (ZERO_SHA.test(sha)) return LABELS.uncommitted;
      }
      if (!sha) {
        const l = await run(['-C', p.path, 'log', '-1', '--format=%H', '--', file], { timeoutMs: 10000 });
        sha = l.code === 0 ? l.stdout.trim() : '';
        // Staged but in no commit yet: git log finds nothing, or fails because the repository has no commits at all.
        if (!sha && (l.code === 0 || (await run(['-C', p.path, 'rev-parse', '--verify', '-q', 'HEAD'], { timeoutMs: 5000 })).code !== 0)) return LABELS.uncommitted;
      }
    }
    if (!info.urls.length) return LABELS['no-remote'];
    const ref = sha ? await onRemote(p.path, sha) : '';
    if (!ref) return LABELS.unpushed;
    // which remote: refs/remotes/<name>/<branch>
    const remoteName = ref.split('/')[2] || '';
    const urlR = /^[\w.-]+$/.test(remoteName) && !remoteName.startsWith('-')
      ? await run(['-C', p.path, 'remote', 'get-url', remoteName], { timeoutMs: 5000 }) : { code: 1, stdout: '' };
    const url = urlR.code === 0 ? urlR.stdout.trim() : info.urls[0];
    const slug = githubSlug(url);
    const vis = await isPublic(slug);
    if (vis === 'public') {
      return { level: 'public', label: 'Public on GitHub', note: `It’s pushed to ${slug}, which is a public repository: anyone can read it, and bots scan GitHub for keys within minutes. Treat the key as stolen.`, remote: slug };
    }
    const host = slug ? 'GitHub' : remoteHost(url);
    return {
      level: 'pushed', label: `Pushed to ${host}`, remote: slug || host,
      note: vis === 'private'
        ? `It’s pushed to ${slug}, a private repository: everyone with access to it, and every clone, has the key.`
        : `It’s pushed to ${slug || host}. Everyone with access to that repository, and every clone, has the key.`,
    };
  }

  const targets = findings.filter(appliesTo).slice(0, 400);
  let i = 0;
  const worker = async () => {
    while (i < targets.length) {
      const f = targets[i++];
      try {
        const e = await classify(f);
        if (!e) continue;
        const next = severityFor(f, e.level);
        f.exposure = { level: e.level, label: e.label, note: e.note, ...(e.remote ? { remote: e.remote } : {}), ...(next !== f.severity ? { from: f.severity } : {}) };
        f.severity = next;
      } catch (err) { opts.log?.(`exposure: ${err?.message || err}`); }
    }
  };
  await Promise.all(Array.from({ length: Math.min(6, targets.length) }, worker));
  return findings;
}
