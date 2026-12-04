/** Public balance lookups. Only derived public addresses are sent; no secret ever leaves the device. */
import type { Balance, Finding, Hit } from "./scan.ts";

const TIMEOUT_MS = 9000;

async function request(url: string, body?: unknown, fetchImpl: typeof fetch = fetch): Promise<any> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
  try {
    const res = await fetchImpl(url, {
      method: body === undefined ? "GET" : "POST",
      headers: body === undefined ? { Accept: "application/json" } : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: ctl.signal,
    });
    if (!res.ok) throw new Error(`http ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

export function formatAmount(raw: bigint, decimals: number): string {
  const neg = raw < 0n;
  const abs = neg ? -raw : raw;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const frac = (abs % base).toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${neg ? "-" : ""}${whole}${frac ? "." + frac : ""}`;
}

const result = (unit: string, raw: bigint, decimals: number, txCount: number): Balance => ({
  status: "ok",
  unit,
  amount: formatAmount(raw, decimals),
  raw,
  txCount,
});
const failed = (unit: string, error: string): Balance => ({ status: "error", unit, amount: "0", raw: 0n, txCount: 0, error });

const BTC_HOSTS = {
  mainnet: ["https://mempool.space/api", "https://blockstream.info/api"],
  testnet: ["https://mempool.space/testnet/api", "https://blockstream.info/testnet/api"],
};
let btcTurn = 0;

async function bitcoin(address: string, network: string, f: typeof fetch): Promise<Balance> {
  const hosts = [...BTC_HOSTS[network === "testnet" ? "testnet" : "mainnet"]];
  // Spread load across two explorers and fall back to the other if one throttles.
  if (btcTurn++ % 2 === 1) hosts.reverse();
  let last = "explorer unavailable";
  for (const host of hosts) {
    try {
      const info = await request(`${host}/address/${address}`, undefined, f);
      const c = info.chain_stats ?? {};
      const m = info.mempool_stats ?? {};
      const funded = BigInt(c.funded_txo_sum ?? 0) + BigInt(m.funded_txo_sum ?? 0);
      const spent = BigInt(c.spent_txo_sum ?? 0) + BigInt(m.spent_txo_sum ?? 0);
      return result("BTC", funded - spent, 8, Number(c.tx_count ?? 0) + Number(m.tx_count ?? 0));
    } catch (e) {
      last = String((e as Error).message || e).slice(0, 80);
    }
  }
  return failed("BTC", last);
}

async function ethereum(address: string, f: typeof fetch): Promise<Balance> {
  let last = "rpc unavailable";
  for (const endpoint of ["https://ethereum.publicnode.com", "https://cloudflare-eth.com"]) {
    try {
      const batch = [
        { jsonrpc: "2.0", id: 1, method: "eth_getBalance", params: [address, "latest"] },
        { jsonrpc: "2.0", id: 2, method: "eth_getTransactionCount", params: [address, "latest"] },
      ];
      const payload = await request(endpoint, batch, f);
      const by = new Map<number, any>((Array.isArray(payload) ? payload : []).map((x: any) => [x.id, x]));
      const wei = BigInt(by.get(1)?.result ?? "0x0");
      const nonce = Number(BigInt(by.get(2)?.result ?? "0x0"));
      return result("ETH", wei, 18, nonce);
    } catch (e) {
      last = String((e as Error).message || e).slice(0, 80);
    }
  }
  return failed("ETH", last);
}

async function solana(address: string, f: typeof fetch): Promise<Balance> {
  // Public Solana RPC endpoints reject JSON-RPC batches, so these are single calls.
  let last = "rpc unavailable";
  for (const endpoint of ["https://solana-rpc.publicnode.com", "https://api.mainnet-beta.solana.com"]) {
    try {
      const bal = await request(endpoint, { jsonrpc: "2.0", id: 1, method: "getBalance", params: [address] }, f);
      const lamports = BigInt(bal?.result?.value ?? 0);
      let txs = 0;
      try {
        const sigs = await request(endpoint, { jsonrpc: "2.0", id: 2, method: "getSignaturesForAddress", params: [address, { limit: 5 }] }, f);
        txs = Array.isArray(sigs?.result) ? sigs.result.length : 0;
      } catch {
        /* balance is enough */
      }
      return result("SOL", lamports, 9, txs);
    } catch (e) {
      last = String((e as Error).message || e).slice(0, 80);
    }
  }
  return failed("SOL", last);
}

export function lookupOne(h: Hit, f: typeof fetch = fetch): Promise<Balance> {
  if (h.chain === "bitcoin") return bitcoin(h.address, h.network, f);
  if (h.chain === "ethereum") return ethereum(h.address, f);
  return solana(h.address, f);
}

export function isFunded(b?: Balance): boolean {
  return !!b && b.status === "ok" && (b.raw > 0n || b.txCount > 0);
}

/** Look up each unique address once (capped), a few at a time. Mutates the hits' `balance`. */
export async function attachBalances(
  findings: Finding[],
  opts: { limit?: number; workers?: number; fetchImpl?: typeof fetch; onProgress?: (done: number, total: number) => void } = {},
): Promise<{ capped: boolean }> {
  const limit = opts.limit ?? 48;
  const f = opts.fetchImpl ?? fetch.bind(globalThis);
  const byKey = new Map<string, Hit[]>();
  for (const finding of findings)
    for (const h of finding.addresses) {
      const k = `${h.chain}|${h.network}|${h.address}`;
      byKey.set(k, [...(byKey.get(k) ?? []), h]);
    }
  const keys = [...byKey.keys()];
  const todo = keys.slice(0, limit);
  for (const k of keys.slice(limit)) for (const h of byKey.get(k)!) h.balance = { status: "capped", unit: "", amount: "0", raw: 0n, txCount: 0 };
  let done = 0;
  let next = 0;
  const worker = async () => {
    while (next < todo.length) {
      const key = todo[next++];
      const hits = byKey.get(key)!;
      let b: Balance;
      try {
        b = await lookupOne(hits[0], f);
      } catch (e) {
        b = failed("", String((e as Error).message || e).slice(0, 80));
      }
      for (const h of hits) h.balance = b;
      opts.onProgress?.(++done, todo.length);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, opts.workers ?? 3) }, worker));
  return { capped: keys.length > limit };
}
