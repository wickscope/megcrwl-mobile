import type { Finding } from "./scan.ts";

const q = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);

/** Addresses only, never secrets: address,chain,format,balance,transactions. One row per unique address. */
export function addressesCsv(findings: Finding[]): string {
  const seen = new Set<string>();
  const rows = ["address,chain,format,balance,transactions"];
  for (const f of findings)
    for (const a of f.addresses) {
      const k = `${a.chain}|${a.address}`;
      if (seen.has(k)) continue;
      seen.add(k);
      const b = a.balance;
      const bal = b?.status === "ok" ? `${b.amount} ${b.unit}` : "";
      rows.push([a.address, a.chain, a.format, bal, b?.status === "ok" ? String(b.txCount) : ""].map(q).join(","));
    }
  return rows.join("\n") + "\n";
}
