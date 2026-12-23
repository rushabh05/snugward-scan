# snugward-scan

Finds API keys and other secrets left lying around in your code and on your Mac.

```bash
npx github:rushabh05/snugward-scan ~/Projects
```

It needs Node.js 20.10 or newer and git. It has no dependencies.

```
  snugward-scan  checked 1 folder in 0.2s

  ● CRITICAL (1)

    Stripe live secret key in src/pay.js
    shop · src/pay.js:2
    sk_l…Pk (48 chars)
    Pushed to GitHub
    → Roll the key at dashboard.stripe.com/apikeys and check recent charges/payouts for anything …
    id 6383c4a2003a
```

(A made-up project with a made-up key.)

## What it looks at

- **Your projects.** Source and config files, and `.env` files that git tracks. An `.env` file that git doesn't track is where keys belong, so it isn't reported.
- **Git history**, with `--history`. A key you deleted is still in the old commits.
- **Your home folder** (macOS only). Credential files such as `~/.aws/credentials` and `~/.npmrc`, shell history and startup files, SSH keys without a passphrase, private keys in Downloads, Desktop and Documents, and AI app configs. Use `--folders-only` to skip this.

For each key in a git repository, it says how far the key has travelled: only on this Mac, committed, or pushed to a remote. That decides how serious it is.

macOS may ask whether your terminal can read Downloads, Desktop or Documents. If you say no, those folders are skipped.

## What it doesn't do

- **It makes no network requests.** So it can't tell you whether a key still works, or whether a repository is public. (`npx` itself goes online to download the scanner.)
- **It writes no files and changes nothing.**
- **It never prints a whole key.** You see the first and last few characters and the length.

You can check the first two yourself: `npm test` runs the scanner in a macOS sandbox that refuses all network access and every file write.

The source is plain JavaScript with no build step. The key patterns are in `src/scanners/repo/secrets.js`.

## Limits

It matches known key formats, and uses a randomness check for values assigned to names like `apiKey` or `password`. It will miss keys in formats it doesn't know, and it will sometimes flag something harmless. Values that look like test data are ranked lower.

It skips files over 1 MB, binary files, and folders such as `node_modules` and `dist`. A history search stops after 90 seconds or 1.5 million lines in one repository. When that happens it says so and exits with code 2.

To hide a false positive, add a `.snugwardignore` file to the project with the finding's id or rule, one per line, and optionally a path:

```
3fa1c09be7d2
secret.generic-secret tests/*
```

## Options

| Option | What it does |
|---|---|
| `--history` | Also search every past commit (slower) |
| `--folders-only` | Skip your home folder |
| `--all` | List low-priority findings too |
| `--json` | Print the results as JSON |
| `--fail-on <severity>` | Exit with code 1 at `critical`, `high`, `medium` or `low` and above, for CI |

Exit codes: 0 when the scan finished, 1 when `--fail-on` matched, 2 when something went wrong or a history search was cut short.

## Snugward

This is the free part of [Snugward](https://snugward.site), a $5 Mac app. The app also fixes what it finds, blocks new keys at `git commit`, checks your Mac's security settings and startup items, and clears out junk. The app isn't open source.

The code here is copied from the app by a script, so a few comments mention parts of the app that aren't in this repository.

Found a missed key or a false positive? [Open an issue](https://github.com/rushabh05/snugward-scan/issues) or write to rushabhyeole03@gmail.com. Please don't include the key itself.

## License

[MIT](LICENSE)
