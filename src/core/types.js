// Snugward data contract. Every scanner, the runner, the CLI, the local server
// and the dashboard agree on these shapes. Plain JS + JSDoc: zero build step.
//
// HARD RULE: no field of a Finding (or anything in Report.data) may ever hold a
// raw secret value. Use redact() for previews and fingerprint() for identity,
// and call ctx.registerSecret(raw) so the runner's leak guard can verify it.

export const SEVERITIES = /** @type {const} */ (['critical', 'high', 'medium', 'low', 'info']);

export const CATEGORIES = /** @type {const} */ ([
  'secret',       // leaked keys, tokens, private keys
  'env',          // Env Doctor: .env drift and exposure
  'dependency',   // known-vulnerable or malicious packages
  'code',         // SAST-lite smells
  'git',          // git hygiene
  'app',          // Electron / mobile / Firebase / web / LLM app checks
  'agent',        // AI agent + MCP config hygiene
  'supply-chain', // repos and packages that auto-run code
  'posture',      // Mac settings (FileVault, SIP, firewall ...)
  'persistence',  // launch agents, login items, cron ...
  'credential',   // credentials stored on disk, shell history
  'network',      // listeners, hosts file, proxy, DNS
  'tamper',       // shell rc tampering, rogue root certs, sudoers
]);

export const CATEGORY_LABELS = {
  secret: 'Secrets', env: 'Env Doctor', dependency: 'Dependencies', code: 'Code',
  git: 'Git hygiene', app: 'App checks', agent: 'AI agents', 'supply-chain': 'Supply chain',
  posture: 'Mac settings', persistence: 'Startup items', credential: 'Credentials',
  network: 'Network', tamper: 'Tampering',
};

/**
 * @typedef {'critical'|'high'|'medium'|'low'|'info'} Severity
 * @typedef {'confirmed'|'likely'|'possible'} Confidence
 * @typedef {typeof CATEGORIES[number]} Category
 *
 * @typedef {Object} Location
 * @property {string} [file]   path RELATIVE to the project root (or absolute for mac findings)
 * @property {number} [line]   1-based
 * @property {string} [detail] e.g. "commit a1b2c3d", "launchd label com.foo.agent"
 *
 * @typedef {'chmod'|'gitignore-append'|'env-example'|'dockerignore-create'|'git-rm-cached'|'env-move-secret'|'env-example-blank'|'history-scrub'|'mcp-keychain'} FixKind
 *
 * Typed, safe, automatable fixes. Never a shell string. Executed by core/fixes.js.
 *   chmod               { path: absPath, mode: '600' }
 *   gitignore-append    { repo: absRepoRoot, patterns: '.env\n.env.*\n!.env.example' }
 *   env-example         { dir: absDir }   writes/merges .env.example with keys only
 *   dockerignore-create { dir: absDir }   creates .dockerignore excluding .env*, .git, node_modules
 *   git-rm-cached       { repo: absRepoRoot, path: relPath }  untrack, keep file on disk
 *   env-move-secret     { project: absPath, file: relPath, line, fp, name }  key in JS/TS/Python code → .env (core/fix-secrets.js)
 *   env-example-blank   { file: absPath, key }               real value in .env.example → KEY=
 *   history-scrub       { file: ~/.zsh_history|~/.bash_history|~/.sh_history }  drop lines with secrets
 *   mcp-keychain        { file: AI-app config, server, project? }  MCP token → Keychain, server started via snugward run
 * @typedef {Object} FixAction
 * @property {FixKind} kind
 * @property {Record<string,string>} params
 * @property {string} label    button text, e.g. "Add .env to .gitignore"
 *
 * @typedef {Object} Fix
 * @property {string[]} steps      human steps, always present
 * @property {FixAction} [action]  present only when Snugward can apply it automatically
 * @property {{id: string, label: string}} [open]  a System Settings page for a posture check (POST /api/open-settings {id})
 *
 * @typedef {Object} Finding
 * @property {string} id           stable id: findingId(ruleId, target, location, fingerprint)
 * @property {string} ruleId       dotted, e.g. "secret.aws-access-key", "env.missing-required"
 * @property {string} title        short, specific: "AWS access key in src/config.ts"
 * @property {Category} category
 * @property {Severity} severity
 * @property {Confidence} confidence
 * @property {string} target       absolute project path, or "mac"
 * @property {string} [project]    project display name (relative to the scan root)
 * @property {Location} [location]
 * @property {string} [evidence]   REDACTED preview only
 * @property {string} [fingerprint] sha256 prefix of the secret (cross-project reuse)
 * @property {string} why          one or two sentences: why this matters
 * @property {Fix} fix
 * @property {string[]} [tags]     e.g. ['test-fixture'], ['public-by-design'], ['client-exposed']
 * @property {{level: 'local'|'committed'|'pushed'|'public', label: string, note?: string, remote?: string, from?: Severity}} [exposure]
 *           how far a leaked key has travelled (core/exposure.js); `from` = the scanner's severity when exposure changed it
 *
 * @typedef {Object} Project
 * @property {string} name    path relative to the scan root, e.g. "SQL_online_ide"
 * @property {string} path    absolute
 * @property {boolean} isGit
 * @property {string[]} kinds detected stacks: node, python, go, rust, swift, flutter, electron, expo, nextjs, firebase, docker
 *
 * @typedef {Object} ScanContext
 * @property {string} home
 * @property {boolean} online       network lookups allowed (OSV etc.). Default false.
 * @property {boolean} history      scan full git history for secrets. Default false.
 * @property {(msg: string) => void} log           progress text for the UI
 * @property {(raw: string) => void} registerSecret raw values the leak guard must never see in output
 * @property {(key: string, value: any) => void} attach  structured data for the dashboard (see ReportData)
 * @property {string} [platform]    'darwin' | 'win32' (which device scanners run)
 * @property {Function} [exec]      run(cmd, args, opts) replacement; Windows scanners use it for every system call (tests fake it)
 * @property {NodeJS.ProcessEnv} [env] environment the Windows scanners read (%APPDATA%, %SystemRoot%, …)
 * @property {Date|string} [now]    "today" for date checks (update age, support end dates)
 *
 * @typedef {Object} ProjectScanner
 * @property {string} id
 * @property {string} title
 * @property {'project'} scope
 * @property {(project: Project, ctx: ScanContext) => Promise<Finding[]>} run
 *
 * @typedef {Object} MacScanner   a device scanner (macOS or Windows; 'mac' means "this device")
 * @property {string} id
 * @property {string} title
 * @property {'mac'} scope
 * @property {(ctx: ScanContext) => Promise<Finding[]>} run
 *
 * ---- structured data for the dashboard (Report.data) ----
 *
 * @typedef {Object} EnvKeyRow
 * @property {string} key
 * @property {string[]} usedIn       up to 3 "file:line" refs
 * @property {boolean|null} required true = no fallback in code, false = has default, null = not used
 * @property {string[]} definedIn    env files defining it, e.g. [".env", ".env.local"]
 * @property {boolean} inExample
 * @property {boolean} clientExposed NEXT_PUBLIC_/EXPO_PUBLIC_/VITE_/REACT_APP_ + secret-ish name
 * @property {'ok'|'missing'|'unused'|'undocumented'|'empty'|'placeholder'|'exposed'} status
 *
 * @typedef {Object} EnvUnit
 * @property {string} project   project name
 * @property {string} dir       path relative to project root ("" = root)
 * @property {string[]} envFiles
 * @property {EnvKeyRow[]} keys
 *
 * @typedef {Object} PostureCheck
 * @property {string} id
 * @property {string} title       "FileVault disk encryption"
 * @property {string} group       "Disk" | "Integrity" | "Firewall" | "Sharing" | "Login" | "Updates" | "Hardening"
 * @property {'pass'|'fail'|'warn'|'unknown'} status
 * @property {string} [detail]
 * @property {Severity} severity  severity if failing
 *
 * @typedef {Object} PersistenceItem
 * @property {string} kind        LaunchAgent | LaunchDaemon | LoginItem | Cron | Extension
 *                                (Windows: Run key | Startup folder | Scheduled task | Service | Winlogon | IFEO | AppInit | WMI)
 * @property {string} label
 * @property {string} path        plist path
 * @property {string} [program]
 * @property {boolean|null} signed
 * @property {string} [signer]    authority / team id
 * @property {boolean} apple
 * @property {boolean} [microsoft] Windows: signed by Microsoft
 * @property {string[]} flags     reasons it looks suspicious ([] = fine)
 *
 * @typedef {Object} Listener
 * @property {string} process
 * @property {number} pid
 * @property {string} address     "*:3000", "127.0.0.1:5432"
 * @property {boolean} exposed    bound to all interfaces
 *
 * @typedef {Object} ReportData
 * @property {EnvUnit[]} [env]
 * @property {PostureCheck[]} [posture]
 * @property {PersistenceItem[]} [persistence]
 * @property {Listener[]} [listeners]
 * @property {{added: any[], removed: any[], changed: any[], since: string}} [diff]
 *
 * @typedef {Object} ScannerRun
 * @property {string} id
 * @property {string} title
 * @property {'project'|'mac'} scope
 * @property {number} ms
 * @property {number} count
 * @property {string} [error]
 *
 * @typedef {Object} Score
 * @property {number} value   0-100
 * @property {'A'|'B'|'C'|'D'|'F'} grade
 * @property {Record<Severity, number>} bySeverity  open findings
 * @property {Record<string, number>} byCategory
 *
 * @typedef {Object} Report
 * @property {1} version
 * @property {string} id
 * @property {string} startedAt   ISO
 * @property {string} finishedAt  ISO
 * @property {{os: string, platform?: string, release: string, arch: string, hostname: string, node: string}} host  os: 'macOS' | 'Windows'
 * @property {string[]} roots
 * @property {{online: boolean, history: boolean, mac: boolean}} options
 * @property {Project[]} projects
 * @property {Finding[]} findings     open findings (ignored ones removed)
 * @property {number} ignoredCount
 * @property {Score} score
 * @property {ReportData} data
 * @property {ScannerRun[]} scanners
 * @property {{since: string, prevId: string, prevScore: number|null, newIds: string[], gone: number}} [delta]
 *           compared with the previous scan of the same folders: findings that are new (info left out), and how many went away
 */

// ---------------------------------------------------------------------------
// Local server API (snugward ui). Bound to 127.0.0.1 only. Every /api request
// must send header  x-snugward-token: <token>  (the token arrives in the page URL
// as ?t=<token>; the dashboard stores it in sessionStorage and strips the URL).
// Host header must be 127.0.0.1:<port> or localhost:<port> (DNS-rebinding guard).
//
// GET  /api/state            -> { report: Report|null, settings: Settings, version: string, running: boolean }
// GET  /api/reports          -> { reports: {id, finishedAt, score}[] }   (history, newest first, max 30)
// POST /api/scan             body { roots?: string[], mac?: boolean, online?: boolean, history?: boolean } -> { started: true }
// GET  /api/events           Server-Sent Events stream:
//        event: scan-start  data { roots, projects: number }
//        event: progress    data { scanner, title, project?, done, total }
//        event: finding     data Finding
//        event: log         data { msg }
//        event: scan-done   data Report
//        event: scan-error  data { message }
// POST /api/fix              body { id, dryRun: boolean } -> { ok, preview: string, applied: boolean, error? }
// POST /api/ignore           body { id, reason? } -> { ok }
// POST /api/unignore         body { id } -> { ok }
// GET  /api/defense          -> { guard: {installed, hooksPath}, schedule: {installed, hour}, vault: {projects: {name, keys: string[]}[]} }
// POST /api/defense/guard    body { install: boolean } -> { ok, message }
// POST /api/defense/schedule body { install: boolean, hour?: number } -> { ok, message }
// POST /api/settings         body Partial<Settings> -> Settings
//
// @typedef {Object} Settings
// @property {string[]} roots        default scan roots
// @property {boolean} online
// @property {boolean} history
// ---------------------------------------------------------------------------

// Snugward is free: every feature is available to everyone. No licensing code exists.
