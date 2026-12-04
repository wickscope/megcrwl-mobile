# megCRWL (mobile)

Scan wallet backups on your phone or desktop. Pick files (or paste text) and megCRWL finds wallet secrets, derives the public addresses, and checks their balances. **Files and keys never leave your device and are never displayed.** Only derived public addresses are sent to public explorers.

Live: https://wickscope.github.io/megcrwl-mobile/

This is the browser port of the Python CLI [wickscope/megcrwl](https://github.com/wickscope/megcrwl). It reuses the CLI's detection rules and was checked against it: on the CLI's sample backups it finds the same wallets and every address the CLI derives.

## What it finds

Bitcoin WIF and mini keys, BIP39 mnemonics (12 to 24 words, with a nearby labelled passphrase), Electrum v2 seeds, Ethereum hex keys and encrypted keystores (never decrypted), Solana keypairs (base58 and JSON arrays), BIP32/49/84/86 extended keys (`xprv`, `yprv`, `zprv` and the public forms), and watch-only addresses. It derives BTC (legacy, nested SegWit, native SegWit, Taproot), ETH and SOL addresses. Nothing is signed or broadcast.

## Privacy and secrets

- Everything runs in the browser. There is no server, no account and no API key anywhere in the app or repo.
- Secrets are held in memory only while scanning, then dropped. Results and the CSV export contain public addresses only.
- Balance checks use public endpoints (mempool.space and blockstream.info for Bitcoin, publicnode for Ethereum and Solana). Public endpoints are rate limited, so a very large scan may show "unavailable" for some addresses. If heavier use is ever needed, put an RPC key in a server-side proxy, never in this client.

## Develop

```
npm ci
npm test
npm run build   # static build into dist/
```

GitHub Actions (`.github/workflows/pages.yml`) tests, builds and deploys to GitHub Pages on every push to `main`. Pages must be enabled once under Settings → Pages → Source: GitHub Actions.
