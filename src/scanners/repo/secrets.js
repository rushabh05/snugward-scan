// Secret scanner (PLAN §4.1). A table of high-signal rules plus an entropy-gated
// generic rule, with triage (test fixtures → info, public-by-design keys → low,
// placeholders ignored). Optional full git-history scan.
//
// scanText() is pure and synchronous: the commit guard imports it to scan staged diffs.
import { projectFiles } from '../../core/fsutil.js';
import { streamLines, GIT_SAFE_CONFIG } from '../../core/exec.js';
import { planMove } from '../../core/move-secret.js';
import { redact, fingerprint, entropy, isPlaceholder, isTestPath, cleanEnvValue, SECRETISH_NAME_RE } from '../../core/redact.js';
import {
  makeFinding, fileText, trackedFiles, lowerSeverity, isEnvFile, isEnvExample, isMinified, LOCKFILE_RE,
  isCommentLine, lineIndex, extOf, baseOf, DOC_EXT,
} from './_util.js';

// ---------------------------------------------------------------------------
// Rule table. `re` must be global; the secret is capture group `group` (default 1).
// `kw`  case-sensitive substrings, `kwi` lowercase substrings: a cheap prefilter.
// `strong` rules have a distinctive prefix/shape; they also run on minified/long lines and docs.
// `check(value, m, text)` may return false (drop) or overrides {id,label,sev,conf,tags}.

const B64URL = 'A-Za-z0-9_\\-';
/** Random tokens mix digits, upper and lower case; identifiers usually do not. */
const mixedCase = (v) => /\d/.test(v) && /[a-z]/.test(v) && /[A-Z]/.test(v);
/** @param {string} id @param {string} label @param {string} prefix literal @param {string} body regex @param {string} sev */
function prefixRule(id, label, prefix, body, sev, provider, extra = {}) {
  const esc = prefix.replace(/[.*+?^${}()|[\]\\$]/g, '\\$&');
  return { id, label, re: new RegExp(`(?<![A-Za-z0-9_])(${esc}${body})(?![A-Za-z0-9_\\-])`, 'g'), sev, conf: 'likely', kw: [prefix], strong: true, provider, ...extra };
}

const ASSIGN = `["']?\\s*(?:[:=]|=>|:=)\\s*["']?`;

const RULES = [
  // --- cloud ---
  { id: 'gcp-service-account', label: 'Google Cloud service-account private key', provider: 'gcp',
    re: /"private_key"\s*:\s*"(-----BEGIN [A-Z ]*PRIVATE KEY-----[^"]{64,}?-----END [A-Z ]*PRIVATE KEY-----(?:\\n)?)"/g,
    sev: 'critical', conf: 'likely', kw: ['"private_key"'], strong: true, noPh: true, noFake: true,
    check: (v, m, text) => (/"type"\s*:\s*"service_account"/.test(text) ? { conf: 'confirmed' } : { label: 'Private key in JSON', provider: 'generic' }) },
  { id: 'private-key', label: 'Private key', provider: 'pem',
    re: /(-----BEGIN ((?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED|SSH2 ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{40,16000}?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)/g,
    sev: 'critical', conf: 'likely', kw: ['PRIVATE KEY'], strong: true, noPh: true, noFake: true,
    check: (v, m) => {
      const body = v.replace(/-----[A-Z0-9 ]+-----/g, '').replace(/\\n|\\r|\s/g, '').replace(/^Proc-Type:.*?DEK-Info:[^\s]*/, '');
      if ((body.match(/[A-Za-z0-9+/=]/g) || []).length < 64 || /\.\.\.|xxxx|XXXX|<|\$\{/.test(body)) return false;
      const kind = (m[2] || '').trim();
      if (/ENCRYPTED/.test(kind)) return { label: 'Encrypted private key', sev: 'medium' };
      if (kind === 'PGP') return { label: 'PGP private key block' };
      if (kind === 'OPENSSH') return { label: 'SSH private key' };
      return kind ? { label: `${kind} private key` } : {};
    } },
  { id: 'aws-access-key', label: 'AWS access key ID', provider: 'aws',
    re: /(?<![A-Za-z0-9])((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})(?![A-Za-z0-9])/g, sev: 'high', conf: 'likely',
    kw: ['AKIA', 'ASIA', 'ABIA', 'ACCA'], strong: true,
    check: (v) => (v.startsWith('ASIA') ? { label: 'AWS temporary access key ID', sev: 'medium' } : {}) },
  { id: 'aws-secret-key', label: 'AWS secret access key', provider: 'aws',
    re: new RegExp(`(?:aws_?secret_?(?:access_?)?key|secret_?access_?key|aws_?secret)${ASSIGN}([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])`, 'gi'),
    sev: 'critical', conf: 'likely', kwi: ['secret'], strong: true, check: (v) => entropy(v) >= 4 },
  prefixRule('azure-storage-key', 'Azure storage account key', 'AccountKey=', '[A-Za-z0-9+/]{86}==', 'critical', 'azure'),
  { id: 'azure-ad-secret', label: 'Azure AD client secret', provider: 'azure',
    re: /(?<![A-Za-z0-9_~.-])([A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.-]{31,34})(?![A-Za-z0-9_~.-])/g, sev: 'high', conf: 'possible', kw: ['Q~'], strong: true },
  prefixRule('digitalocean-token', 'DigitalOcean token', 'dop_v1_', '[a-f0-9]{64}', 'critical', 'digitalocean'),
  prefixRule('digitalocean-oauth', 'DigitalOcean OAuth token', 'doo_v1_', '[a-f0-9]{64}', 'critical', 'digitalocean'),
  prefixRule('digitalocean-refresh', 'DigitalOcean refresh token', 'dor_v1_', '[a-f0-9]{64}', 'high', 'digitalocean'),
  { id: 'heroku-key', label: 'Heroku API key', provider: 'heroku',
    re: new RegExp(`heroku[\\w\\s"'.-]{0,30}?(?:api_?key|token|key|secret)${ASSIGN}([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\\b`, 'gi'),
    sev: 'high', conf: 'likely', kwi: ['heroku'] },
  prefixRule('heroku-token', 'Heroku API token', 'HRKU-', `[${B64URL}]{58,62}`, 'high', 'heroku'),
  { id: 'vercel-token', label: 'Vercel token', provider: 'vercel',
    re: new RegExp(`vercel[\\w\\s"'.-]{0,30}?(?:token|key|secret)${ASSIGN}([A-Za-z0-9]{24})(?![A-Za-z0-9])`, 'gi'),
    sev: 'high', conf: 'likely', kwi: ['vercel'] },
  prefixRule('netlify-token', 'Netlify access token', 'nfp_', '[A-Za-z0-9]{36,40}', 'high', 'netlify'),
  { id: 'netlify-token-named', label: 'Netlify access token', provider: 'netlify',
    re: new RegExp(`netlify[\\w\\s"'.-]{0,30}?(?:token|key|auth)${ASSIGN}([A-Za-z0-9_-]{40,46})(?![A-Za-z0-9_-])`, 'gi'),
    sev: 'high', conf: 'likely', kwi: ['netlify'] },
  { id: 'cloudflare-token', label: 'Cloudflare API token', provider: 'cloudflare',
    re: new RegExp(`cloudflare[\\w\\s"'.-]{0,30}?(?:api_?token|token|api_?key|key)${ASSIGN}([A-Za-z0-9_-]{37,40})(?![A-Za-z0-9_-])`, 'gi'),
    sev: 'high', conf: 'likely', kwi: ['cloudflare'] },
  prefixRule('cloudflare-origin-ca', 'Cloudflare Origin CA key', 'v1.0-', '[a-f0-9]{24}-[a-f0-9]{146}', 'high', 'cloudflare'),
  prefixRule('vault-token', 'HashiCorp Vault token', 'hvs.', `[${B64URL}]{90,120}`, 'high', 'generic'),
  { id: 'terraform-cloud-token', label: 'Terraform Cloud token', provider: 'generic',
    re: /\b([a-z0-9]{14}\.atlasv1\.[a-z0-9_=-]{60,70})(?![a-z0-9_=-])/g, sev: 'high', conf: 'likely', kw: ['atlasv1'], strong: true },
  prefixRule('pulumi-token', 'Pulumi access token', 'pul-', '[a-f0-9]{40}', 'high', 'generic'),
  prefixRule('doppler-token', 'Doppler token', 'dp.pt.', '[A-Za-z0-9]{40,44}', 'high', 'generic'),
  prefixRule('databricks-token', 'Databricks token', 'dapi', '[a-f0-9]{32}(?:-\\d)?', 'high', 'generic'),
  prefixRule('planetscale-token', 'PlanetScale token', 'pscale_tkn_', '[A-Za-z0-9_.-]{32,64}', 'high', 'generic'),
  prefixRule('planetscale-password', 'PlanetScale password', 'pscale_pw_', '[A-Za-z0-9_.-]{32,64}', 'high', 'generic'),
  // --- AI providers ---
  prefixRule('anthropic-key', 'Anthropic API key', 'sk-ant-', `[${B64URL}]{40,200}`, 'critical', 'anthropic'),
  { id: 'openai-key', label: 'OpenAI API key', provider: 'openai',
    re: /(?<![A-Za-z0-9_])(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,250})(?![A-Za-z0-9_-])/g, sev: 'critical', conf: 'likely',
    kw: ['sk-proj-', 'sk-svcacct-', 'sk-admin-'], strong: true },
  { id: 'openai-legacy-key', label: 'OpenAI API key', provider: 'openai',
    re: /\b(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b/g, sev: 'critical', conf: 'confirmed', kw: ['T3BlbkFJ'], strong: true },
  prefixRule('openrouter-key', 'OpenRouter API key', 'sk-or-v1-', '[a-f0-9]{64}', 'high', 'openrouter'),
  { id: 'deepseek-style-key', label: 'API key (DeepSeek-style sk-…)', provider: 'deepseek',
    re: /(?<![A-Za-z0-9_-])(sk-[a-f0-9]{32})(?![A-Za-z0-9_-])/g, sev: 'high', conf: 'likely', kw: ['sk-'], strong: true },
  { id: 'sk-style-key', label: 'API key (OpenAI-compatible sk-…)', provider: 'generic',
    re: /(?<![A-Za-z0-9_-])(sk-[A-Za-z0-9]{32,64})(?![A-Za-z0-9_-])/g, sev: 'high', conf: 'possible', kw: ['sk-'], strong: true,
    check: (v) => /\d/.test(v) && /[A-Za-z]/.test(v.slice(3)) && entropy(v) >= 3.5 },
  prefixRule('huggingface-token', 'Hugging Face token', 'hf_', '[A-Za-z]{34}', 'high', 'huggingface', { check: (v) => /[a-z]/.test(v.slice(3)) && /[A-Z]/.test(v) }),
  prefixRule('groq-key', 'Groq API key', 'gsk_', '[A-Za-z0-9]{52}', 'high', 'groq'),
  prefixRule('replicate-token', 'Replicate API token', 'r8_', '[A-Za-z0-9]{37}', 'high', 'generic'),
  prefixRule('perplexity-key', 'Perplexity API key', 'pplx-', '[A-Za-z0-9]{48}', 'high', 'generic'),
  prefixRule('xai-key', 'xAI API key', 'xai-', '[A-Za-z0-9]{80}', 'high', 'generic'),
  // --- Google ---
  { id: 'google-api-key', label: 'Google API key', provider: 'google',
    re: /(?<![A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9_-])/g, sev: 'high', conf: 'likely', kw: ['AIza'], strong: true },
  prefixRule('google-oauth-secret', 'Google OAuth client secret', 'GOCSPX-', `[${B64URL}]{28}`, 'high', 'google'),
  { id: 'google-oauth-token', label: 'Google OAuth access token', provider: 'google',
    re: /(?<![A-Za-z0-9_])(ya29\.[0-9A-Za-z_-]{30,})/g, sev: 'medium', conf: 'likely', kw: ['ya29.'], strong: true },
  { id: 'firebase-fcm-key', label: 'Firebase Cloud Messaging server key', provider: 'google',
    re: /(?<![A-Za-z0-9_-])(AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140})(?![A-Za-z0-9_-])/g, sev: 'high', conf: 'likely', kw: ['AAAA'], strong: true },
  // --- code hosting / package registries ---
  prefixRule('github-pat', 'GitHub personal access token', 'ghp_', '[A-Za-z0-9]{36}', 'critical', 'github'),
  prefixRule('github-oauth', 'GitHub OAuth token', 'gho_', '[A-Za-z0-9]{36}', 'critical', 'github'),
  prefixRule('github-user-token', 'GitHub user-to-server token', 'ghu_', '[A-Za-z0-9]{36}', 'high', 'github'),
  prefixRule('github-server-token', 'GitHub server-to-server token', 'ghs_', '[A-Za-z0-9]{36}', 'high', 'github'),
  prefixRule('github-refresh-token', 'GitHub refresh token', 'ghr_', '[A-Za-z0-9]{36,76}', 'high', 'github'),
  prefixRule('github-fine-grained-pat', 'GitHub fine-grained token', 'github_pat_', '[A-Za-z0-9_]{80,90}', 'critical', 'github'),
  prefixRule('gitlab-pat', 'GitLab personal access token', 'glpat-', '[A-Za-z0-9_-]{20,}', 'critical', 'gitlab'),
  prefixRule('gitlab-runner-token', 'GitLab runner token', 'glrt-', '[A-Za-z0-9_-]{20,}', 'high', 'gitlab'),
  prefixRule('gitlab-deploy-token', 'GitLab deploy token', 'gldt-', '[A-Za-z0-9_-]{20,}', 'high', 'gitlab'),
  prefixRule('npm-token', 'npm access token', 'npm_', '[A-Za-z0-9]{36}', 'critical', 'npm', { check: mixedCase }),
  prefixRule('pypi-token', 'PyPI upload token', 'pypi-AgEIcHlwaS5vcmc', `[${B64URL}]{50,}`, 'critical', 'pypi'),
  // --- messaging ---
  { id: 'slack-token', label: 'Slack token', provider: 'slack',
    re: /(?<![A-Za-z0-9_-])(xox[abposr]-(?:\d+-)?[A-Za-z0-9-]{10,250})(?![A-Za-z0-9-])/g, sev: 'high', conf: 'likely', kw: ['xox'], strong: true,
    check: (v) => /\d/.test(v) },
  prefixRule('slack-app-token', 'Slack app-level token', 'xapp-', '\\d-[A-Z0-9]+-\\d+-[a-z0-9]+', 'high', 'slack'),
  { id: 'slack-webhook', label: 'Slack incoming webhook URL', provider: 'slack',
    re: /(https:\/\/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9+/]{20,120})/g, sev: 'medium', conf: 'likely', kw: ['hooks.slack.com'], strong: true },
  { id: 'telegram-bot-token', label: 'Telegram bot token', provider: 'telegram',
    re: /(?<![A-Za-z0-9_])(\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])/g, sev: 'high', conf: 'likely', kw: [':AA'], strong: true },
  { id: 'discord-bot-token', label: 'Discord bot token', provider: 'discord',
    re: /(?<![A-Za-z0-9_-])([MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38})(?![A-Za-z\d_-])/g, sev: 'high', conf: 'likely', kwi: ['discord'], strong: true },
  { id: 'discord-webhook', label: 'Discord webhook URL', provider: 'discord',
    re: /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{60,70})/g, sev: 'medium', conf: 'likely', kwi: ['discord'], strong: true },
  { id: 'twilio-api-key', label: 'Twilio API key', provider: 'twilio',
    re: /(?<![A-Za-z0-9])(SK[0-9a-f]{32})(?![A-Za-z0-9])/g, sev: 'high', conf: 'likely', kwi: ['twilio'], strong: true },
  { id: 'twilio-auth-token', label: 'Twilio auth token', provider: 'twilio',
    re: new RegExp(`twilio[\\w\\s"'.-]{0,30}?(?:auth_?token|token|secret)${ASSIGN}([a-f0-9]{32})(?![a-f0-9])`, 'gi'), sev: 'high', conf: 'likely', kwi: ['twilio'] },
  { id: 'sendgrid-key', label: 'SendGrid API key', provider: 'sendgrid',
    re: /(?<![A-Za-z0-9_])(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])/g, sev: 'high', conf: 'likely', kw: ['SG.'], strong: true },
  { id: 'mailgun-key', label: 'Mailgun API key', provider: 'mailgun',
    re: /(?<![A-Za-z0-9_-])(key-[0-9a-f]{32})(?![A-Za-z0-9])/g, sev: 'high', conf: 'likely', kwi: ['mailgun'], strong: true },
  { id: 'mailchimp-key', label: 'Mailchimp API key', provider: 'generic',
    re: /(?<![A-Za-z0-9])([0-9a-f]{32}-us\d{1,2})(?![A-Za-z0-9])/g, sev: 'high', conf: 'likely', kw: ['-us'], strong: true },
  prefixRule('resend-key', 'Resend API key', 're_', '[A-Za-z0-9]{8}_[A-Za-z0-9]{24}', 'high', 'generic', { check: mixedCase }),
  { id: 'facebook-token', label: 'Facebook access token', provider: 'generic',
    re: /(?<![A-Za-z0-9])(EAA[BCDGIMQRYZ][A-Za-z0-9]{80,})/g, sev: 'high', conf: 'likely', kw: ['EAA'], strong: true },
  { id: 'twitter-bearer', label: 'X/Twitter bearer token', provider: 'generic',
    re: /(?<![A-Za-z0-9])(AAAAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{30,})/g, sev: 'medium', conf: 'likely', kw: ['AAAAAAAAAAAAAAAAAAAAA'], strong: true, noPh: true },
  // --- payments ---
  prefixRule('stripe-live-secret', 'Stripe live secret key', 'sk_live_', '[A-Za-z0-9]{20,247}', 'critical', 'stripe'),
  prefixRule('stripe-restricted-key', 'Stripe live restricted key', 'rk_live_', '[A-Za-z0-9]{20,247}', 'high', 'stripe'),
  prefixRule('stripe-test-secret', 'Stripe test secret key', 'sk_test_', '[A-Za-z0-9]{20,247}', 'low', 'stripe', { tags: ['test-key'] }),
  prefixRule('stripe-webhook-secret', 'Stripe webhook signing secret', 'whsec_', '[A-Za-z0-9+/=]{24,}', 'high', 'stripe'),
  prefixRule('shopify-token', 'Shopify access token', 'shpat_', '[a-fA-F0-9]{32}', 'critical', 'shopify'),
  prefixRule('shopify-custom-token', 'Shopify custom app token', 'shpca_', '[a-fA-F0-9]{32}', 'critical', 'shopify'),
  prefixRule('shopify-private-token', 'Shopify private app token', 'shppa_', '[a-fA-F0-9]{32}', 'critical', 'shopify'),
  prefixRule('shopify-shared-secret', 'Shopify shared secret', 'shpss_', '[a-fA-F0-9]{32}', 'high', 'shopify'),
  prefixRule('square-access-token', 'Square access token', 'sq0atp-', '[0-9A-Za-z_-]{22}', 'critical', 'square'),
  prefixRule('square-oauth-secret', 'Square OAuth secret', 'sq0csp-', '[0-9A-Za-z_-]{43}', 'critical', 'square'),
  prefixRule('square-token', 'Square access token', 'EAAA', '[A-Za-z0-9_-]{60}', 'high', 'square'),
  { id: 'braintree-token', label: 'Braintree/PayPal production access token', provider: 'paypal',
    re: /(access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32})/g, sev: 'critical', conf: 'likely', kw: ['access_token$production$'], strong: true },
  { id: 'paypal-secret', label: 'PayPal client secret', provider: 'paypal',
    re: new RegExp(`paypal[\\w\\s"'.-]{0,30}?(?:client_?)?secret${ASSIGN}([A-Za-z0-9_-]{40,80})(?![A-Za-z0-9_-])`, 'gi'), sev: 'high', conf: 'likely', kwi: ['paypal'] },
  prefixRule('razorpay-live-key-id', 'Razorpay live key ID', 'rzp_live_', '[A-Za-z0-9]{14}', 'medium', 'razorpay'),
  prefixRule('razorpay-test-key-id', 'Razorpay test key ID', 'rzp_test_', '[A-Za-z0-9]{14}', 'info', 'razorpay', { tags: ['test-key'] }),
  { id: 'razorpay-secret', label: 'Razorpay key secret', provider: 'razorpay',
    re: new RegExp(`razorpay[\\w\\s"'.-]{0,30}?(?:key_?)?secret${ASSIGN}([A-Za-z0-9]{24})(?![A-Za-z0-9])`, 'gi'), sev: 'critical', conf: 'likely', kwi: ['razorpay'] },
  // --- SaaS ---
  { id: 'supabase-secret-key', label: 'Supabase secret key', provider: 'supabase',
    re: /(?<![A-Za-z0-9_])(sb_secret_[A-Za-z0-9_-]{20,})/g, sev: 'critical', conf: 'likely', kw: ['sb_secret_'], strong: true },
  prefixRule('notion-token', 'Notion integration token', 'ntn_', '[0-9]{11}[A-Za-z0-9]{35}', 'high', 'generic'),
  { id: 'notion-legacy-token', label: 'Notion integration token', provider: 'generic',
    re: /(?<![A-Za-z0-9_])(secret_[A-Za-z0-9]{43})(?![A-Za-z0-9])/g, sev: 'high', conf: 'possible', kw: ['secret_'], strong: true, check: mixedCase },
  prefixRule('linear-key', 'Linear API key', 'lin_api_', '[A-Za-z0-9]{40}', 'high', 'generic'),
  prefixRule('atlassian-token', 'Atlassian API token', 'ATATT3', '[A-Za-z0-9_=-]{180,200}', 'high', 'generic'),
  { id: 'sentry-token', label: 'Sentry auth token', provider: 'generic',
    re: /(?<![A-Za-z0-9_])(sntr[ysu]_[A-Za-z0-9+/=_]{60,})/g, sev: 'high', conf: 'likely', kw: ['sntrys_', 'sntryu_', 'sntrus_'], strong: true },
  prefixRule('newrelic-key', 'New Relic user API key', 'NRAK-', '[A-Z0-9]{27}', 'high', 'generic'),
  prefixRule('postman-key', 'Postman API key', 'PMAK-', '[a-f0-9]{24}-[a-f0-9]{34}', 'high', 'generic'),
  prefixRule('grafana-sa-token', 'Grafana service-account token', 'glsa_', '[A-Za-z0-9]{32}_[a-f0-9]{8}', 'high', 'generic'),
  prefixRule('grafana-cloud-token', 'Grafana Cloud token', 'glc_', '[A-Za-z0-9+/]{32,400}={0,2}', 'high', 'generic'),
  { id: 'mapbox-secret', label: 'Mapbox secret token', provider: 'generic',
    re: /(?<![A-Za-z0-9_])(sk\.eyJ1[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})/g, sev: 'high', conf: 'likely', kw: ['sk.eyJ'], strong: true },
  { id: 'age-secret-key', label: 'age encryption secret key', provider: 'generic',
    re: /(AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58})/g, sev: 'critical', conf: 'likely', kw: ['AGE-SECRET-KEY-'], strong: true },
  // --- tokens with structure ---
  { id: 'jwt', label: 'JSON Web Token', provider: 'jwt',
    re: /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])/g, sev: 'medium', conf: 'possible', kw: ['eyJ'], strong: true,
    check: (v) => {
      let payload;
      try { payload = JSON.parse(Buffer.from(v.split('.')[1], 'base64url').toString('utf8')); } catch { return false; }
      if (!payload || typeof payload !== 'object') return false;
      if (payload.role === 'service_role') return { id: 'supabase-service-role', label: 'Supabase service_role key', sev: 'critical', conf: 'confirmed', provider: 'supabase' };
      if (payload.role === 'anon' && (payload.iss === 'supabase' || payload.ref)) return false; // public by design
      if (typeof payload.exp === 'number' && payload.exp * 1000 < Date.now()) return { sev: 'low', label: 'Expired JSON Web Token' };
      return {};
    } },
  // --- connection strings / URLs with credentials ---
  { id: 'db-connection-string', label: 'Database URL with inline password', provider: 'db',
    re: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|clickhouse)(?:\+[a-z0-9]+)?):\/\/([^\s:@/'"`<>]{0,128}):([^\s@/'"`<>]{3,256})@([A-Za-z0-9._-]+|\[[0-9a-fA-F:]+\])/gi,
    group: 3, sev: 'high', conf: 'likely', kwi: ['://'], url: true },
  { id: 'url-basic-auth', label: 'Password in URL', provider: 'generic',
    re: /\b(https?|ftp|smtps?|ldaps?|wss?):\/\/([^\s:@/'"`<>]{1,128}):([^\s@/'"`<>]{3,256})@([A-Za-z0-9._-]+)/gi,
    group: 3, sev: 'medium', conf: 'likely', kwi: ['://'], url: true },
  // --- generic, entropy-gated ---
  { id: 'generic-secret', label: 'Hard-coded secret', provider: 'generic', generic: true,
    re: /(?<![A-Za-z0-9_])["']?([A-Za-z_][A-Za-z0-9_.-]{1,80})["']?(?:\s*:\s*[A-Za-z][\w<>[\]|]*)?\s*(?:=|:|:=|=>|\?\?=|\|\|=)\s*[rRbBuU]{0,2}(["'`])([^"'`\s\\]{16,256})\2/g,
    group: 3, nameGroup: 1, sev: 'medium', conf: 'possible' },
  { id: 'generic-secret', label: 'Hard-coded secret', provider: 'generic', generic: true, configOnly: true,
    re: /^[ \t]*(?:-[ \t]*)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*[:=][ \t]*([^\s"'#`][^\s#"'`]{15,255})[ \t]*(?:#.*)?$/gm,
    group: 2, nameGroup: 1, sev: 'medium', conf: 'possible' },
];

const ENV_LINE_RULE = { id: 'env-file-secret', label: 'Secret in committed env file', provider: 'generic', envOnly: true,
  re: /^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*=[ \t]*(.*)$/gm, group: 2, nameGroup: 1, sev: 'critical', conf: 'likely' };

const CONFIG_EXT = new Set(['yml', 'yaml', 'toml', 'ini', 'cfg', 'conf', 'properties', 'env']);

const GENERIC_NAME_RE = /(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?key|secret[_-]?key|signing[_-]?key|encryption[_-]?key|client[_-]?secret|credentials?|bearer)$/i;
const GENERIC_NAME_EXCLUDE = /(public|publishable|url$|uri$|endpoint|path$|file$|filename|name$|type$|header|field|prompt|label|placeholder|regex|pattern|_id$|count|length|expir|ttl|limit|format|prefix|suffix|env_?var|description|hint|message|max|min|input|key_?name|token_?name|csrf|cache)/i;

// Values that are obviously templates: drop entirely.
const PLACEHOLDER_BODY_RE = /your[-_ ]?|[-_]here\b|replace[-_]?me|change[-_]?me|insert[-_]|enter[-_]|<[A-Za-z _-]+>|\$\{|\{\{|%\(|^\$[A-Z_]/i;
// Values that look like well-known fakes or demos: keep, but triage to info.
const FAKE_RE = /EXAMPLE|[Ee]xample|FAKE|[Ff]ake|DUMMY|[Dd]ummy|SAMPLE|[Ss]ample|PLACEHOLDER|[Pp]laceholder|REDACTED|[Rr]edacted|0123456789|123456789|abcdefghij|ABCDEFGHIJ|deadbeef|DEADBEEF|1234abcd|abcd1234|TESTKEY|[Tt]est[_-]?[Kk]ey|[Mm]ock/;
const COMMON_DEFAULT_PASSWORDS = new Set(['postgres', 'password', 'passw0rd', 'root', 'admin', 'secret', 'example', 'mysql', 'guest',
  'pass', 'test', 'testing', '123456', '12345678', 'changeme', 'redis', 'mongo', 'mongodb', 'rabbitmq', 'user', 'default', 'dev',
  'development', 'local', 'pwd', 'qwerty', 'letmein', 'docker', 'supabase', 'prisma', 'app', 'demo']);
const LOCAL_HOST_RE = /^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|::1|host\.docker\.internal|[a-z][a-z0-9_-]*)$|\.local$|\.internal$|\.test$|\.example$|^example\.(com|org|net)$/i;

// Files where a Google key is expected to ship to clients (Firebase web/mobile config, Maps).
const PUBLIC_KEY_FILE_RE = /(^|\/)(google-services\.json|GoogleService-Info\.plist|firebase[\w.-]*\.(js|ts|jsx|tsx|json|dart)|firebase_options\.dart|AndroidManifest\.xml|Info\.plist|app\.json|app\.config\.[jt]s|eas\.json|index\.html)$/i;
const CLIENT_DIR_RE = /(^|\/)(src|app|components|pages|lib|public|web|mobile|ios|android|frontend|client|static|assets|views|screens|hooks|utils)(\/|$)/i;
const CLIENT_EXT = new Set(['js', 'jsx', 'ts', 'tsx', 'mjs', 'vue', 'svelte', 'html', 'dart', 'swift', 'kt', 'java', 'm', 'plist', 'xml', 'json']);

/** Fix guidance per provider. */
const ROTATE = {
  aws: 'Deactivate and delete the key in AWS Console → IAM → Users → Security credentials, then create a new one (or switch to short-lived SSO/role credentials).',
  gcp: 'Delete this key in Google Cloud Console → IAM & Admin → Service accounts → Keys, then create a new one (or use Workload Identity instead of key files).',
  google: 'Regenerate or delete the key in Google Cloud Console → APIs & Services → Credentials.',
  anthropic: 'Revoke the key at console.anthropic.com → Settings → API keys and create a new one.',
  openai: 'Revoke the key at platform.openai.com/api-keys and create a new one.',
  openrouter: 'Revoke the key at openrouter.ai/keys and create a new one.',
  deepseek: 'Revoke the key in the provider dashboard (DeepSeek: platform.deepseek.com/api_keys) and create a new one.',
  github: 'Revoke the token at github.com/settings/tokens (or the app settings) and create a new one with the smallest scopes.',
  gitlab: 'Revoke the token in GitLab → Preferences → Access tokens and create a new one.',
  npm: 'Revoke the token at npmjs.com → Access Tokens; check recent package publishes for anything you did not release.',
  pypi: 'Revoke the token at pypi.org → Account settings → API tokens; check recent releases.',
  slack: 'Revoke the token/webhook in your Slack app settings (api.slack.com/apps) and create a new one.',
  stripe: 'Roll the key at dashboard.stripe.com/apikeys and check recent charges/payouts for anything unexpected.',
  razorpay: 'Regenerate the key at dashboard.razorpay.com → Account & Settings → API keys and check recent payouts.',
  paypal: 'Rotate the credentials in the PayPal/Braintree developer dashboard.',
  supabase: 'Rotate the key in Supabase → Project settings → API (JWT secret / secret keys) and redeploy every service that uses it.',
  twilio: 'Rotate the credentials in the Twilio console (Account → API keys & tokens).',
  sendgrid: 'Delete the key in SendGrid → Settings → API Keys and create a new one.',
  telegram: 'Revoke the token with @BotFather (/revoke) and update your bot.',
  discord: 'Reset the bot token / delete the webhook in the Discord developer portal.',
  db: 'Change the database user\'s password and update every service that uses it.',
  pem: 'Treat the key as compromised: generate a new key pair, replace the public key wherever it is trusted (servers, GitHub, certificates) and delete the old one.',
  jwt: 'If this token is still valid, revoke it (or rotate the signing secret that issued it).',
  generic: 'Revoke this credential in the issuing service\'s dashboard and create a new one.',
};

function rotateStep(provider) { return ROTATE[provider] || ROTATE.generic; }

// ---------------------------------------------------------------------------

/** Obvious template values (your-key-here, <token>, ${VAR}, xxxxxxxx). */
export function isPlaceholderish(value) {
  const v = String(value);
  if (!v.trim()) return true;
  if (PLACEHOLDER_BODY_RE.test(v)) return true;
  if (/(.)\1{7,}/.test(v)) return true;                 // xxxxxxxx, 00000000
  if (/^[xX*.•-]+$/.test(v)) return true;
  return false;
}

function looksFake(value) {
  if (FAKE_RE.test(value)) return true;
  const body = value.replace(/^[a-z]{2,6}[_-]/i, '');
  if (body.length >= 20 && entropy(body) < 3.0) return true;
  return false;
}

function isPublicGoogleContext(relPath, text, index) {
  if (PUBLIC_KEY_FILE_RE.test(relPath)) return true;
  const around = text.slice(Math.max(0, index - 400), index + 400);
  if (/authDomain|messagingSenderId|projectId|storageBucket|firebase|initializeApp|maps\.googleapis|google_maps|GoogleMap|geo\.API_KEY|googleMapsApiKey|MAPS_API_KEY|places/i.test(around)) return true;
  const ext = extOf(relPath);
  if (CLIENT_EXT.has(ext) && CLIENT_DIR_RE.test(relPath) && !/(^|\/)(server|api|backend|functions)(\/|$)/i.test(relPath)) return true;
  return false;
}

function genericValueOk(name, value) {
  if (!GENERIC_NAME_RE.test(name) || GENERIC_NAME_EXCLUDE.test(name)) return false;
  if (value.length < 16 || entropy(value) < 3.5) return false;
  if (!/\d/.test(value) || !/[A-Za-z]/.test(value)) return false;
  if (/^[A-Z][A-Z0-9_]+$/.test(value) && value.includes('_')) return false;     // env var name
  if (/^(https?:|file:|\/|\.\.?\/|~\/|[A-Za-z]:\\)/.test(value)) return false;    // URL / path
  if (/^[a-z]+(?:[-_.][a-z0-9]+)+$/.test(value)) return false;                   // slug / dotted name
  if (/process\.env|os\.environ|getenv|import\.meta|\$\{|\{\{|%\(|^\$/.test(value)) return false;
  if (/^(sha\d+|md5)[-:]/i.test(value)) return false;                             // integrity hashes
  if (isPlaceholder(value)) return false;
  return true;
}

/**
 * Scan one text blob for secrets. Pure and synchronous.
 * Returns RAW values — callers must redact() before showing or storing anything.
 * @param {string} text
 * @param {string} [relPath] path used for triage (test paths, env files, public-by-design files)
 * @returns {{ruleId: string, title: string, severity: import('../../core/types.js').Severity,
 *   confidence: import('../../core/types.js').Confidence, value: string, line: number, tags: string[],
 *   label: string, provider: string}[]}
 */
export function scanText(text, relPath = '') {
  if (!text || typeof text !== 'string') return [];
  const out = [];
  const ext = extOf(relPath);
  const envFile = relPath ? isEnvFile(relPath) : false;
  const envExample = relPath ? isEnvExample(relPath) : false;
  const testPath = relPath ? isTestPath(relPath) : false;
  const minified = isMinified(relPath);
  const docFile = DOC_EXT.has(ext);
  const configFile = CONFIG_EXT.has(ext) || /(^|\/)(docker-compose[\w.-]*|compose[\w.-]*)\.ya?ml$/.test(relPath);
  const lower = text.toLowerCase();
  const li = lineIndex(text);
  const claimed = [];          // [start, end) spans already reported
  const seenValues = new Set();

  const rules = envFile ? [...RULES.filter((r) => !r.generic), ENV_LINE_RULE] : RULES;
  for (const rule of rules) {
    if (rule.kw && !rule.kw.some((k) => text.includes(k))) continue;
    if (rule.kwi && !rule.kwi.some((k) => lower.includes(k))) continue;
    if (rule.generic && (envExample || docFile || minified)) continue;
    if (rule.configOnly && !configFile) continue;
    if (envExample && !rule.strong) continue;
    rule.re.lastIndex = 0;
    let m;
    let guard = 0;
    while ((m = rule.re.exec(text)) !== null) {
      if (m[0].length === 0) { rule.re.lastIndex++; continue; }
      if (++guard > 5000) break;
      const g = rule.group ?? 1;
      let value = m[g];
      if (!value) continue;
      const start = m.index + m[0].indexOf(value);
      const end = start + value.length;
      const line = li.lineAt(start);
      const lineText = li.lineText(line);
      if (!rule.strong && lineText.length > 2000) continue;
      if (claimed.some(([s, e]) => start < e && end > s)) continue;

      let id = rule.id, label = rule.label, sev = rule.sev, conf = rule.conf, provider = rule.provider;
      const tags = [...(rule.tags || [])];

      if (rule.generic || rule.envOnly) {
        const name = m[rule.nameGroup].split('.').pop();
        if (rule.envOnly) {
          value = cleanEnvValue(value);
          if (!SECRETISH_NAME_RE.test(name) || value.length < 8 || isPlaceholder(value) || isPlaceholderish(value)) continue;
          if (/^(https?:\/\/)?(localhost|127\.0\.0\.1)/.test(value) && !/:[^/@]+@/.test(value)) continue;
          if (/^(true|false|\d+)$/i.test(value)) continue;
          label = `Secret ${name} in committed env file`;
        } else {
          if (isCommentLine(lineText)) continue;
          if (!genericValueOk(name, value)) continue;
          label = `Hard-coded ${name}`;
        }
      }
      if (rule.url) {
        const user = m[2] || '';
        const host = m[4] || '';
        if (isPlaceholderish(value) || isPlaceholder(value) || /^\$|^%|^\{|^:/.test(value) || isPlaceholderish(user)) continue;
        if (/^(user(name)?|pass(word)?|pwd|x+|\*+)$/i.test(value)) continue;
        if (/^(identifier|john_?doe|jane_?doe|my_?user|your_?user|db_?user|someone|foo|bar|name)$/i.test(user)) continue;
        if (docFile) { sev = lowerSeverity(sev); conf = 'possible'; tags.push('docs'); }
        if (LOCAL_HOST_RE.test(host) || COMMON_DEFAULT_PASSWORDS.has(value.toLowerCase())) {
          sev = 'low';
          if (COMMON_DEFAULT_PASSWORDS.has(value.toLowerCase()) || value.length < 8) tags.push('default-password');
          label = COMMON_DEFAULT_PASSWORDS.has(value.toLowerCase()) ? `${rule.id === 'db-connection-string' ? 'Database URL' : 'URL'} with a default password` : `${label} (local host)`;
          tags.push('local-dev');
        }
      }
      if (rule.check) {
        const r = rule.check(value, m, text);
        if (r === false) continue;
        if (r && typeof r === 'object') {
          if (r.id) id = r.id;
          if (r.label) label = r.label;
          if (r.sev) sev = r.sev;
          if (r.conf) conf = r.conf;
          if (r.provider) provider = r.provider;
          if (r.tags) tags.push(...r.tags);
        }
      }
      if (!rule.generic && !rule.envOnly && !rule.url && !rule.noPh && isPlaceholderish(value.replace(/^[A-Za-z]{2,8}[_.-]/, ''))) continue;

      // triage
      if (provider === 'google' && id === 'google-api-key' && isPublicGoogleContext(relPath, text, start)) {
        sev = 'low'; tags.push('public-by-design');
        label = /google-services|GoogleService-Info|firebase/i.test(relPath + text.slice(Math.max(0, start - 400), start + 400))
          ? 'Firebase/Google API key (public by design)' : 'Google API key in client code (public by design)';
      }
      if (envFile && sev !== 'info' && !tags.some((t) => t === 'test-key' || t === 'local-dev' || t === 'public-by-design')) { sev = 'critical'; tags.push('env-file'); }
      if (testPath || (!rule.noFake && looksFake(value))) {
        sev = 'info'; tags.push('test-fixture');
        if (conf === 'confirmed') conf = 'likely';
      }
      if (seenValues.has(value)) { claimed.push([start, end]); continue; }
      seenValues.add(value);
      claimed.push([start, end]);
      out.push({
        ruleId: `secret.${id}`,
        title: relPath ? `${label} in ${relPath}` : label,
        severity: /** @type {any} */ (sev),
        confidence: /** @type {any} */ (conf),
        value,
        line,
        tags: [...new Set(tags)],
        label,
        provider,
      });
      // AWS: look for the matching secret key near an access key id
      if (id === 'aws-access-key') {
        const win = text.slice(Math.max(0, start - 400), Math.min(text.length, end + 400));
        const sm = win.match(/(?<![A-Za-z0-9/+=])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/g) || [];
        for (const s of sm) {
          if (entropy(s) < 4.2 || !/[a-z]/.test(s) || !/[A-Z]/.test(s) || !/\d/.test(s) || seenValues.has(s)) continue;
          const sIdx = text.indexOf(s, Math.max(0, start - 400));
          seenValues.add(s);
          claimed.push([sIdx, sIdx + s.length]);
          const fake = testPath || looksFake(s) || tags.includes('test-fixture');
          out.push({ ruleId: 'secret.aws-secret-key', title: relPath ? `AWS secret access key in ${relPath}` : 'AWS secret access key',
            severity: fake ? 'info' : 'critical', confidence: 'likely', value: s, line: li.lineAt(sIdx),
            tags: fake ? ['test-fixture'] : (envFile ? ['env-file'] : []), label: 'AWS secret access key', provider: 'aws' });
          break;
        }
      }
    }
  }
  return out;
}

/**
 * Replace any secret-looking substring of `s` with its redacted preview. Use it before putting
 * free text (commands, config lines) into evidence.
 * @param {string} s @param {(raw: string) => void} [register]
 */
export function safeEvidence(s, register) {
  let v = String(s ?? '');
  for (const hit of scanText(v, '')) {
    if (register) register(hit.value);
    v = v.split(hit.value).join(redact(hit.value));
  }
  return v;
}

// ---------------------------------------------------------------------------

const WHY = {
  default: 'Anyone who can read this file — a teammate, a backup, a leaked laptop or a public repo — can use this key to act as you and run up charges.',
  history: 'Deleting a secret from the code does not remove it from git history; anyone who clones the repo can still dig it out.',
  test: 'This looks like a test or example value, so it is probably harmless — but if it is a real key it is exposed just the same.',
  public: 'Firebase and Maps web keys are designed to ship inside apps, so they are not secret — but an unrestricted key can be abused to run up your Google bill.',
  env: 'This env file is tracked by git, so the secret is in the repository and in every clone of it.',
  local: 'This is a default/local password. It is low risk on your machine, but the same habit in production is how databases get taken over.',
  pem: 'A private key proves identity. Whoever has this file can sign in to the servers or services that trust it, or decrypt what it protects.',
};

function buildFinding(project, hit, relPath, opts = {}) {
  const tags = [...hit.tags];
  const fp = fingerprint(hit.value);
  let why = WHY.default;
  if (hit.provider === 'pem' || hit.ruleId === 'secret.gcp-service-account') why = WHY.pem;
  if (tags.includes('env-file')) why = WHY.env;
  if (tags.includes('local-dev')) why = WHY.local;
  if (tags.includes('public-by-design')) why = WHY.public;
  if (tags.includes('test-fixture')) why = WHY.test;
  if (opts.history) why = WHY.history + ' ' + (tags.includes('test-fixture') ? 'It looks like a test value, though.' : 'Treat it as leaked.');

  let steps;
  if (tags.includes('public-by-design')) {
    steps = [
      'In Google Cloud Console → APIs & Services → Credentials, restrict this key: limit it to your app\'s bundle ID / package name or HTTP referrers, and to only the APIs you use.',
      'For Firebase, enable App Check so only your app can call your backend services.',
      'Set a budget alert so abuse shows up quickly.',
    ];
  } else if (tags.includes('test-fixture')) {
    steps = [
      'If this is a real key, rotate it now and replace it with an obviously fake value (for example AKIAIOSFODNN7EXAMPLE-style).',
      'If it is fake, ignore this finding.',
    ];
  } else if (tags.includes('local-dev')) {
    steps = [
      'Move the connection string into an untracked .env file and read it from an environment variable.',
      'Never reuse this password outside your machine; use a strong unique one in any shared environment.',
    ];
  } else {
    steps = [
      rotateStep(hit.provider),
      'Put the new value in an untracked .env file and read it from an environment variable instead of hard-coding it.',
    ];
    if (opts.history || opts.tracked) {
      steps.push('The old value stays in git history: after rotating, purge it with `git filter-repo --replace-text` (or BFG) and force-push, or treat the old key as public forever.');
    }
  }
  if (opts.envTracked) {
    steps.push(`Stop tracking the env file: \`git rm --cached ${relPath}\` and add it to .gitignore.`);
  }
  return makeFinding(project, {
    ruleId: hit.ruleId,
    title: opts.history ? `${hit.label} in git history (${relPath})` : hit.title,
    category: 'secret',
    severity: hit.severity,
    confidence: hit.confidence,
    file: relPath,
    line: opts.history ? undefined : hit.line,
    detail: opts.history ? `commit ${opts.commit}` : undefined,
    evidence: redact(hit.value),
    fingerprint: fp,
    idExtra: fp,
    why,
    steps,
    tags: opts.history ? [...tags, 'git-history'] : tags,
    action: opts.action,
  });
}

/** Tags where moving the value into .env isn't the fix (a test value, a key meant to be public, an env file). */
const NO_MOVE = ['test-fixture', 'public-by-design', 'env-file', 'default-password'];

/** The "move it to .env" fix for a key in JS/TS/Python code, when it's a whole string literal there. */
function moveAction(project, hit, rel, text) {
  if (hit.tags.some((t) => NO_MOVE.includes(t)) || hit.severity === 'info') return undefined;
  const plan = planMove(text, rel, hit.value, { line: hit.line, provider: hit.provider });
  if (!plan) return undefined;
  return {
    kind: 'env-move-secret',
    params: { project: project.path, file: rel, line: String(plan.line), fp: fingerprint(hit.value), name: plan.name },
    label: plan.kind === 'fallback' ? `Move the default into .env as ${plan.name}` : `Move it to .env as ${plan.name}`,
  };
}

/** Files we never scan for secrets here. */
function skipForSecrets(rel) {
  if (LOCKFILE_RE.test(rel)) return true;
  if (/\.map$/.test(rel)) return true;
  if (/(^|\/)\.git\//.test(rel)) return true;
  return false;
}

/** @type {import('../../core/types.js').ProjectScanner} */
export default {
  id: 'secrets',
  title: 'Secrets in code',
  scope: 'project',
  async run(project, ctx) {
    const files = await projectFiles(project);
    const tracked = await trackedFiles(project);
    /** @type {import('../../core/types.js').Finding[]} */
    const findings = [];
    const treeFps = new Set();

    for (const rel of files) {
      if (skipForSecrets(rel)) continue;
      if (isEnvExample(rel)) continue;                         // Env Doctor owns examples
      const envTracked = isEnvFile(rel) && tracked.has(rel);
      if (isEnvFile(rel) && !envTracked) continue;             // Env Doctor owns untracked .env
      const text = await fileText(project, rel);
      if (!text) continue;
      const hits = scanText(text, rel);
      for (const hit of hits) {
        if (!hit.tags.includes('default-password')) ctx.registerSecret(hit.value);
        treeFps.add(fingerprint(hit.value));
        findings.push(buildFinding(project, hit, rel, { tracked: tracked.has(rel), envTracked, action: envTracked ? undefined : moveAction(project, hit, rel, text) }));
      }
    }

    if (ctx.history && project.isGit) {
      ctx.log(`secrets: scanning git history of ${project.name}`);
      const histFps = new Set();
      let commit = '';
      let file = '';
      let chunk = [];
      let chunkLen = 0;
      const flush = () => {
        if (!chunk.length || !file || skipForSecrets(file) || isEnvExample(file)) { chunk = []; chunkLen = 0; return; }
        const hits = scanText(chunk.join('\n'), file);
        chunk = []; chunkLen = 0;
        for (const hit of hits) {
          const fp = fingerprint(hit.value);
          if (!hit.tags.includes('default-password')) ctx.registerSecret(hit.value);
          if (treeFps.has(fp) || histFps.has(fp)) continue;
          histFps.add(fp);
          const h = { ...hit, severity: lowerSeverity(hit.severity) };
          if (hit.severity === 'info') h.severity = 'info';
          findings.push(buildFinding(project, h, file, { history: true, commit }));
        }
      };
      // --no-textconv + GIT_SAFE_CONFIG: the repo's own .git/config must not pick programs for us to run
      const read = await streamLines('git', [...GIT_SAFE_CONFIG, '-C', project.path, 'log', '-p', '--all', '--no-color', '-U0', '--no-ext-diff', '--no-textconv', '--no-renames', '--format=%x01commit %h'],
        (line) => {
          if (line.startsWith('\x01commit ')) { flush(); commit = line.slice(8).trim(); file = ''; return; }
          if (line.startsWith('diff --git ')) { flush(); file = ''; return; }
          if (line.startsWith('+++ ')) { flush(); file = line.startsWith('+++ b/') ? line.slice(6) : ''; return; }
          if (line.startsWith('+') && file) {
            if (line.length > 4000) return;
            chunk.push(line.slice(1));
            chunkLen += line.length;
            if (chunkLen > 512 * 1024) flush();
          }
        }, { maxLines: 1_500_000, timeoutMs: 90000 });
      flush();
      if (read.truncated || read.code) ctx.log(`secrets: only part of the git history of ${project.name} was searched`);
    }
    return findings;
  },
};
