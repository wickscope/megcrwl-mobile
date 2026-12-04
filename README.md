# megCRWL (mobile)

Scan wallet backups on your phone or desktop — or upload a list of **GitHub repo links from any account**, and megCRWL fetches those public repos and scans them with the same detectors as the Linux CLI.

Live: https://wickscope.github.io/megcrwl-mobile/

This is the browser port of the Python CLI [wickscope/megcrwl](https://github.com/wickscope/megcrwl).

## What it does

1. **Backup files / paste** — same as the CLI: scan local text for wallet secrets, derive public addresses, check balances.
2. **Repo link batch** — upload or paste a `.txt` / `.csv` of `https://github.com/owner/repo` (or `owner/repo`) lines. Any owner works; it is not limited to wickscope. Public files matching the CLI’s extensions are fetched and scanned on your device.

**Export TXT** writes `addresses.txt` (addresses only, one per line). On iPhone it opens the share sheet; otherwise it downloads or copies.

## What it finds

Bitcoin WIF and mini keys, BIP39 mnemonics (12 to 24 words, with a nearby labelled passphrase), Electrum v2 seeds, Ethereum hex keys and encrypted keystores (never decrypted), Solana keypairs (base58 and JSON arrays), BIP32/49/84/86 extended keys (`xprv`, `yprv`, `zprv` and the public forms), and watch-only addresses. It derives BTC (legacy, nested SegWit, native SegWit, Taproot), ETH and SOL addresses. Nothing is signed or broadcast.

## Privacy and secrets

- Secrets are held in memory only while scanning, then dropped. Results and the TXT export contain public addresses only.
- No API key is shipped in this app. Public GitHub fetches use the unauthenticated API (rate limited). Private repos are skipped.
- Balance checks use public endpoints (mempool.space / blockstream.info, publicnode for Ethereum and Solana).

## Develop

```
npm ci
npm test
npm run build   # static build into dist/
```

GitHub Actions (`.github/workflows/pages.yml`) tests, builds and deploys to GitHub Pages on every push to `main`.
