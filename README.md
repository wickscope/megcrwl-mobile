# megCRWL (mobile)

Find leaked wallet secrets **in your own GitHub repos** (any account — you may have many) so you can identify wallets, move funds, and scrub the files.

Live: https://wickscope.github.io/megcrwl-mobile/

Browser port of [wickscope/megcrwl](https://github.com/wickscope/megcrwl). Same detectors: BIP39 / Electrum seeds, WIF / mini / ETH hex / Solana keys, xprv/xpub, keystores, watch addresses.

## How to use

1. **Scan** — primary input is a `.txt` with **one repo per line** (`owner/repo` or `https://github.com/owner/repo`, any accounts). Upload that file, or paste the same list. Optional: “Scan account” to list every repo for a username/org (paginated past 1200+).
2. Optional **GitHub token** — paste a fine-grained, read-only Contents token in the app. Stored only on your device (`localStorage` if you check Remember, else `sessionStorage`). Never committed. Use **Forget token** to clear it. Needed for private repos and higher rate limits.
3. Results show the **full secret**, type, repo, path, line, GitHub link, and derived addresses. Funded/active addresses sort first (URGENT).
4. **Export TXT** — full details (secrets included). iOS share sheet / download / copy. **Delete the file after patching.**

## Limits

- Scans the **default-branch tip only**, not full git history. Secrets removed from HEAD can still live in older commits.
- Without a token, GitHub’s unauthenticated rate limit applies; the app waits on `Retry-After` / `X-RateLimit-Reset` and resumes.
- Secrets never leave the browser. Only derived **public addresses** are sent to public explorers for balance checks.

## Develop

```
npm ci && npm test && npm run build
```

GitHub Actions deploys `dist/` to Pages on push to `main`.


## Reliability (public repos)

- **One API call per repo.** Uses the `HEAD` ref for the tree and `raw.githubusercontent.com` for files (raw does not count against the API limit), so a 30-repo batch uses ~30 of the 60/hour unauthenticated calls instead of 60.
- **Auto-waits** on GitHub rate limits and resumes (progress shows "Waiting for GitHub rate limit").
- **Follows truncated trees** on large repos by walking subtrees.
- **Robust list parsing**: BOM, CRLF (Windows TXT), `.git`, trailing slash, `http/https/www`, `tree/`·`blob/` URLs, quotes, comments.
- **Per-repo status** summary (e.g. "30 repos: 28 scanned, 2 private/not found") — a batch never shows a bare "0" when repos were skipped.
- Same detectors and file coverage as the PC CLI; verified mobile finds everything the CLI finds on a synthetic multi-file-type set. Private repos are skipped quietly (the PC version handles those).
