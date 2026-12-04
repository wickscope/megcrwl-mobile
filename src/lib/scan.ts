/** Turn files into a deduplicated list of findings — including full secrets for own-repo patching. */
import { hexToBytes } from "@noble/hashes/utils.js";
import {
  addressesFromElectrum,
  addressesFromMnemonic,
  addressesFromSecp256k1,
  addressesFromXkey,
  checksumEth,
  fingerprint,
  normalizeXkey,
  xkeyIdentity,
  type AddressHit,
  type ElectrumType,
} from "./derive.ts";
import { extractCandidates, type Candidate } from "./extract.ts";

export type Balance = { status: "ok" | "error" | "capped"; unit: string; amount: string; raw: bigint; txCount: number; error?: string };
export type Hit = AddressHit & { balance?: Balance };

export type SourceRef = {
  file: string;
  line: number;
  owner?: string;
  repo?: string;
  path?: string;
  branch?: string;
  htmlUrl?: string;
};

export type Finding = {
  id: string;
  kind: string;
  label: string;
  /** Full secret / seed / key material — shown so the owner can identify and patch. */
  secret: string;
  passphrases: string[];
  sources: SourceRef[];
  addresses: Hit[];
};

export type ScanReport = {
  findings: Finding[];
  filesScanned: number;
  filesSkipped: number;
  warnings: string[];
};

export const MAX_FILE_BYTES = 8 * 1024 * 1024;
const enc = new TextEncoder();

const ASCII_RUN = /[\x20-\x7e]{12,}/g;

/** Decode file bytes the way the CLI does: UTF-8 text as is, binary files by their printable runs. */
export function bytesToText(raw: Uint8Array): string | null {
  if (raw.length === 0) return "";
  const head = raw.subarray(0, 8192);
  if (!head.includes(0)) return new TextDecoder("utf-8").decode(raw);
  const parts: string[] = [];
  const latin = Array.from(raw, (b) => String.fromCharCode(b)).join("");
  for (const m of latin.matchAll(ASCII_RUN)) parts.push(m[0]);
  const utf16 = new TextDecoder("utf-16le").decode(raw.subarray(0, raw.length - (raw.length % 2)));
  for (const m of utf16.matchAll(/[\x20-\x7e]{12,}/g)) parts.push(m[0]);
  if (!parts.length) return null;
  return parts.join("\n").slice(0, 2_000_000);
}

const LABELS: Record<string, string> = {
  bip39: "Seed phrase",
  electrum_v2: "Electrum seed",
  wif: "Private key (WIF)",
  mini: "Mini private key",
  eth_key: "Private key (hex)",
  sol_keypair: "Solana key",
  xprv: "Extended private key",
  xpub: "Extended public key",
  keystore: "Encrypted keystore",
  watch_address: "Address only",
};

/** Parse "owner/repo/path/to/file" (as produced by the crawler) into structured fields. */
export function parseSourceName(
  name: string,
  line: number,
  meta?: { branch?: string },
): SourceRef {
  const parts = name.split("/");
  if (parts.length >= 3 && /^[A-Za-z0-9_.-]+$/.test(parts[0]) && /^[A-Za-z0-9_.-]+$/.test(parts[1])) {
    const owner = parts[0];
    const repo = parts[1];
    const path = parts.slice(2).join("/");
    const branch = meta?.branch || "HEAD";
    const htmlUrl = `https://github.com/${owner}/${repo}/blob/${encodeURIComponent(branch)}/${path
      .split("/")
      .map(encodeURIComponent)
      .join("/")}#L${line}`;
    return { file: name, line, owner, repo, path, branch, htmlUrl };
  }
  return { file: name, line };
}

function build(c: Candidate, file: string, count: number, meta?: { branch?: string }): Finding | null {
  const source = parseSourceName(file, c.line, meta);
  const e = c.extra as Record<string, any>;
  const mk = (
    kind: string,
    id: string,
    secret: string,
    addresses: AddressHit[],
    passphrases: string[] = [],
    label = LABELS[kind],
  ): Finding => ({
    id,
    kind,
    label,
    secret,
    passphrases,
    sources: [source],
    addresses: addresses.map((a) => ({ ...a })),
  });
  switch (c.kind) {
    case "wif": {
      const raw = hexToBytes(e.priv_hex);
      return mk("wif", fingerprint(enc.encode("secp256k1"), raw), c.secret, addressesFromSecp256k1(raw, { compressed: !!e.compressed, network: e.network || "mainnet", path: "wif" }));
    }
    case "mini": {
      const raw = hexToBytes(e.priv_hex);
      const hits = [
        ...addressesFromSecp256k1(raw, { compressed: false, path: "mini", formats: ["p2pkh"], includeEth: true }),
        ...addressesFromSecp256k1(raw, { compressed: true, path: "mini", formats: ["p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr"], includeEth: false }),
      ];
      return mk("mini", fingerprint(enc.encode("secp256k1"), raw), c.secret, hits);
    }
    case "eth_key": {
      const raw = hexToBytes(e.priv_hex);
      return mk("eth_key", fingerprint(enc.encode("secp256k1"), raw), c.secret, addressesFromSecp256k1(raw, { compressed: true, path: "hex", includeEth: true }));
    }
    case "sol_keypair": {
      const address = e.address || "";
      const seed = e.seed_hex || "";
      const hits: AddressHit[] = address ? [{ chain: "solana", network: "mainnet", format: "ed25519", path: "ed25519", address, passphrase: "" }] : [];
      return mk("sol_keypair", fingerprint(enc.encode("ed25519"), hexToBytes(seed)), c.secret, hits);
    }
    case "bip39": {
      const passphrases = (e.passphrases as string[]) ?? [];
      return mk("bip39", fingerprint(enc.encode("bip39"), enc.encode(c.secret)), c.secret, addressesFromMnemonic(c.secret, passphrases, count), passphrases);
    }
    case "electrum_v2":
      return mk(
        "electrum_v2",
        fingerprint(enc.encode("electrum-v2"), enc.encode(c.secret)),
        c.secret,
        addressesFromElectrum(c.secret, (e.electrum_type as ElectrumType) || "standard", count),
      );
    case "xkey": {
      const ident = xkeyIdentity(c.secret);
      const derived = ident ? addressesFromXkey(c.secret, count) : null;
      if (!ident || !derived) return null;
      return mk(derived.priv ? "xprv" : "xpub", ident, c.secret, derived.hits);
    }
    case "keystore": {
      const address = e.address || "";
      const hits: AddressHit[] = address ? [{ chain: "ethereum", network: "mainnet", format: "eip55", path: "keystore", address: checksumEth(address), passphrase: "" }] : [];
      return mk("keystore", fingerprint(enc.encode("keystore"), enc.encode(c.secret)), c.secret, hits);
    }
    case "watch_address": {
      const chain = (e.chain || "bitcoin") as AddressHit["chain"];
      const network = (e.network || "mainnet") as AddressHit["network"];
      const address = chain === "bitcoin" ? c.secret : checksumEth(c.secret);
      return mk("watch_address", fingerprint(enc.encode("addr"), enc.encode(chain), enc.encode(c.secret.toLowerCase())), c.secret, [
        { chain, network, format: e.format || "address", path: "watched", address, passphrase: "" },
      ]);
    }
    default:
      return null;
  }
}

export function scanTexts(
  files: { name: string; text: string; branch?: string }[],
  opts: { count?: number } = {},
): ScanReport {
  const count = opts.count ?? 3;
  const merged = new Map<string, Finding>();
  for (const f of files) {
    for (const cand of extractCandidates(f.text)) {
      const built = build(cand, f.name, count, { branch: f.branch });
      if (!built) continue;
      const existing = merged.get(built.id);
      if (!existing) {
        merged.set(built.id, built);
        continue;
      }
      // Dedupe secret; keep every distinct source location.
      for (const s of built.sources) {
        if (!existing.sources.some((x) => x.file === s.file && x.line === s.line)) existing.sources.push(s);
      }
      for (const p of built.passphrases) {
        if (p && !existing.passphrases.includes(p)) existing.passphrases.push(p);
      }
      const have = new Set(existing.addresses.map((a) => `${a.chain}|${a.path}|${a.address}|${a.passphrase}`));
      for (const a of built.addresses) {
        const k = `${a.chain}|${a.path}|${a.address}|${a.passphrase}`;
        if (!have.has(k)) {
          existing.addresses.push(a);
          have.add(k);
        }
      }
    }
  }
  const findings = [...merged.values()];
  const owned = new Set(findings.filter((f) => f.kind !== "watch_address").flatMap((f) => f.addresses.map((a) => a.address)));
  const kept = findings.filter((f) => f.kind !== "watch_address" || !f.addresses.some((a) => owned.has(a.address)));
  return { findings: kept, filesScanned: files.length, filesSkipped: 0, warnings: [] };
}

export function isFundedFinding(f: Finding): boolean {
  return f.addresses.some((a) => {
    const b = a.balance;
    if (!b || b.status !== "ok") return false;
    return b.raw > 0n || b.txCount > 0;
  });
}

export { normalizeXkey };
