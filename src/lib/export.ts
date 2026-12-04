import { isFundedFinding, type Finding } from "./scan.ts";

export const EXPORT_FILENAME = "megcrwl-findings.txt";

/** Full-detail export for patching. Contains live secrets — delete after use. */
export function findingsTxt(findings: Finding[]): string {
  if (!findings.length) return "";
  const blocks: string[] = [
    "megCRWL findings — CONTAINS LIVE SECRETS. Delete this file after you patch and move funds.",
    `exported: ${new Date().toISOString()}`,
    `findings: ${findings.length}`,
    "",
  ];
  let i = 0;
  for (const f of findings) {
    i += 1;
    const urgent = isFundedFinding(f) ? "YES" : "no";
    blocks.push(`===== [${i}] ${f.label} · urgent=${urgent} =====`);
    blocks.push(`type: ${f.kind}`);
    blocks.push(`secret: ${f.secret}`);
    if (f.passphrases.length) {
      for (const p of f.passphrases) blocks.push(`passphrase: ${p}`);
    }
    for (const s of f.sources) {
      const loc = s.owner && s.repo ? `${s.owner}/${s.repo}` : s.file;
      const path = s.path || s.file;
      blocks.push(`location: ${loc}  path: ${path}  line: ${s.line}`);
      if (s.htmlUrl) blocks.push(`url: ${s.htmlUrl}`);
    }
    for (const a of f.addresses) {
      const bal =
        a.balance?.status === "ok"
          ? `  balance=${a.balance.amount} ${a.balance.unit}  txs=${a.balance.txCount}`
          : "";
      blocks.push(`address: ${a.chain}  ${a.format}  ${a.path}  ${a.address}${bal}`);
    }
    blocks.push("");
  }
  return blocks.join("\n");
}

/** @deprecated addresses-only CSV kept for older tests */
export function addressesCsv(findings: Finding[]): string {
  const q = (s: string) => (/[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s);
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

export function addressesTxt(findings: Finding[]): string {
  const seen = new Set<string>();
  const rows: string[] = [];
  for (const f of findings)
    for (const a of f.addresses) {
      const k = `${a.chain}|${a.address}`;
      if (seen.has(k)) continue;
      seen.add(k);
      rows.push(a.address);
    }
  return rows.length ? `${rows.join("\n")}\n` : "";
}
