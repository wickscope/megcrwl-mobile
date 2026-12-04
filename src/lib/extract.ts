/** Pull candidate secrets out of text. Validation happens before anything is kept. */
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import {
  LENGTHS,
  WORDSET,
  XKEY_PREFIXES,
  bip39Valid,
  decodeBase58,
  decodeMini,
  decodeSolKeypair,
  decodeSolSeed,
  decodeWif,
  electrumV2Type,
  ethAddressValid,
  validScalar,
  xkeyIdentity,
} from "./derive.ts";
import { bech32, bech32m, createBase58check } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2.js";

export type Candidate = { kind: string; secret: string; line: number; extra: Record<string, unknown> };

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_SET = new Set(B58);
const B58_TOKEN = /(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{22,120}(?![1-9A-HJ-NP-Za-km-z])/g;
const XKEY_START = /(?:xprv|xpub|yprv|ypub|zprv|zpub|tprv|tpub|uprv|upub|vprv|vpub)/g;
const WIF_START = /[5KL9c]/g;
const MINI_START = /S/g;
const HEX_TOKEN = /(?<![0-9a-fA-F])(0x)?([0-9a-fA-F]{64})(?![0-9a-fA-F])/g;
const ETH_ADDR = /(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/g;
const BTC_ADDR = /(?<![1-9A-HJ-NP-Za-km-z])(?:[13][1-9A-HJ-NP-Za-km-z]{25,33}|bc1[ac-hj-np-z02-9]{11,87}|tb1[ac-hj-np-z02-9]{11,87})(?![1-9A-HJ-NP-Za-km-z])/g;
const WORD = /[A-Za-z]+/g;
const PASS_RE = /\b(?:passphrase|bip39[ _-]?passphrase|25th[ _-]?word)\b\s*[:=]\s*["']?([^\s"']{1,80})/gi;
const POS_KEY = /private[ _-]?key|privkey|priv[ _-]?key|secret[ _-]?key|ethereum|eth[ _-]?key|wallet|seed|mnemonic/i;
const NEG_KEY = /\b(txid|txhash|tx_hash|transaction|sha256|keccak|signature|merkle|blockhash|commitment|scriptpubkey|pubkey|public)\b/i;
const SOL_POS = /solana|phantom|solflare|secret[ _-]?key|private[ _-]?key|seed/i;
const SOL_ARRAY = /\[(?:\s*\d{1,3}\s*,){63}\s*\d{1,3}\s*\]/g;
const SOL_SEED_ARRAY = /\[(?:\s*\d{1,3}\s*,){31}\s*\d{1,3}\s*\]/g;

const b58check = createBase58check(sha256);
const lineOf = (text: string, index: number) => {
  let n = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
};
const windowOf = (text: string, start: number, end: number, before = 80, after = 40) =>
  text.slice(Math.max(0, start - before), Math.min(text.length, end + after));

function passphrasesNear(text: string, start: number, end: number): string[] {
  const win = text.slice(Math.max(0, start - 280), Math.min(text.length, end + 420));
  const found: string[] = [];
  for (const m of win.matchAll(PASS_RE)) {
    const value = m[1].trim().replace(/^[,;]+|[,;]+$/g, "");
    if (value && !["empty", "none", "null", "false"].includes(value.toLowerCase()) && !found.includes(value)) found.push(value);
  }
  return found.slice(0, 2);
}

function ints(blob: string): number[] | null {
  try {
    const v = JSON.parse(blob);
    if (!Array.isArray(v) || !v.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) return null;
    return v as number[];
  } catch {
    return null;
  }
}

function considerHex(text: string, start: number, end: number, lineCount: number): boolean {
  const win = windowOf(text, start, end);
  const positive = POS_KEY.test(win);
  const negative = NEG_KEY.test(win);
  if (negative && !positive) return false;
  if (positive) return true;
  return text.trim().length <= 80 && lineCount <= 3;
}

function b58Run(text: string, start: number, limit: number): string {
  let out = "";
  for (const ch of text.slice(start, start + limit)) {
    if (!B58_SET.has(ch)) break;
    out += ch;
  }
  return out;
}

export function extractCandidates(text: string): Candidate[] {
  const found: Candidate[] = [];
  const seen = new Set<string>();
  const lineCount = (text.match(/\n/g)?.length ?? 0) + 1;
  const add = (kind: string, secret: string, index: number, extra: Record<string, unknown> = {}) => {
    const key = `${kind}\u0000${secret}`;
    if (seen.has(key)) return;
    seen.add(key);
    found.push({ kind, secret, line: lineOf(text, index), extra });
  };

  for (const m of text.matchAll(XKEY_START)) {
    const run = b58Run(text, m.index!, 120);
    for (let size = Math.min(run.length, 112); size > 99; size--) {
      const token = run.slice(0, size);
      if (xkeyIdentity(token)) {
        add("xkey", token, m.index!);
        break;
      }
    }
  }

  for (const m of text.matchAll(WIF_START)) {
    const run = b58Run(text, m.index!, 52);
    for (const size of [52, 51]) {
      if (run.length < size) continue;
      const token = run.slice(0, size);
      const wif = decodeWif(token);
      if (!wif) continue;
      add("wif", token, m.index!, { priv_hex: bytesToHex(wif.raw), compressed: wif.compressed, network: wif.network });
      break;
    }
  }

  for (const m of text.matchAll(MINI_START)) {
    const run = b58Run(text, m.index!, 30);
    for (let size = Math.min(run.length, 30); size > 21; size--) {
      const token = run.slice(0, size);
      const mini = decodeMini(token);
      if (!mini) continue;
      add("mini", token, m.index!, { priv_hex: bytesToHex(mini) });
      break;
    }
  }

  for (const m of text.matchAll(B58_TOKEN)) {
    const token = m[0];
    if (XKEY_PREFIXES.some((p) => token.startsWith(p)) || decodeWif(token) || decodeMini(token)) continue;
    const raw = decodeBase58(token);
    if (raw.length === 64) {
      const d = decodeSolKeypair(raw);
      if (d) add("sol_keypair", token, m.index!, { seed_hex: bytesToHex(d.seed), address: d.address });
    } else if (raw.length === 32 && SOL_POS.test(windowOf(text, m.index!, m.index! + token.length))) {
      const address = decodeSolSeed(raw);
      if (address) add("sol_keypair", token, m.index!, { seed_hex: bytesToHex(raw), address, seed_only: true });
    }
  }

  for (const m of text.matchAll(HEX_TOKEN)) {
    const has0x = m[1] !== undefined;
    const body = m[2].toLowerCase();
    if (!validScalar(hexToBytes(body))) continue;
    if (!considerHex(text, m.index!, m.index! + m[0].length, lineCount)) continue;
    add("eth_key", has0x ? "0x" + body : body, m.index!, { priv_hex: body });
  }

  for (const m of text.matchAll(SOL_ARRAY)) {
    const values = ints(m[0]);
    if (!values) continue;
    const d = decodeSolKeypair(Uint8Array.from(values));
    if (!d) continue;
    add("sol_keypair", bytesToHex(d.seed), m.index!, { seed_hex: bytesToHex(d.seed), address: d.address, encoding: "json-array" });
  }

  for (const m of text.matchAll(SOL_SEED_ARRAY)) {
    if (!SOL_POS.test(windowOf(text, m.index!, m.index! + m[0].length, 60))) continue;
    const values = ints(m[0]);
    if (!values || values.length !== 32) continue;
    const seed = Uint8Array.from(values);
    const address = decodeSolSeed(seed);
    if (address) add("sol_keypair", bytesToHex(seed), m.index!, { seed_hex: bytesToHex(seed), address, seed_only: true });
  }

  extractMnemonics(text, add);
  extractKeystores(text, add);
  extractWatchAddresses(text, add);
  extractJson(text, add);
  return found;
}

type Add = (kind: string, secret: string, index: number, extra?: Record<string, unknown>) => void;

function extractMnemonics(text: string, add: Add) {
  const tokens = [...text.matchAll(WORD)].map((m) => ({ w: m[0].toLowerCase(), s: m.index!, e: m.index! + m[0].length }));
  const count = tokens.length;
  let index = 0;
  while (index < count) {
    if (!WORDSET.has(tokens[index].w)) {
      index++;
      continue;
    }
    let matched = false;
    for (const length of LENGTHS) {
      if (index + length > count) continue;
      const chunk = tokens.slice(index, index + length);
      if (chunk.some((t) => !WORDSET.has(t.w))) continue;
      const phrase = chunk.map((t) => t.w).join(" ");
      if (bip39Valid(phrase)) {
        add("bip39", phrase, chunk[0].s, { passphrases: passphrasesNear(text, chunk[0].s, chunk[chunk.length - 1].e), words: length });
        index += length;
        matched = true;
        break;
      }
      if (length === 12 || length === 24) {
        const kind = electrumV2Type(phrase);
        if (kind) {
          add("electrum_v2", phrase, chunk[0].s, { electrum_type: kind, words: length });
          index += length;
          matched = true;
          break;
        }
      }
    }
    if (!matched) index++;
  }
}

function tryParseObjectAt(text: string, start: number): unknown {
  // Find the matching brace for a JSON object starting at `start`.
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      if (esc) esc = false;
      else if (c === "\\") esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') inStr = true;
    else if (c === "{") depth++;
    else if (c === "}") {
      depth--;
      if (depth === 0) {
        try {
          return JSON.parse(text.slice(start, i + 1));
        } catch {
          return undefined;
        }
      }
    }
  }
  return undefined;
}

function extractKeystores(text: string, add: Add) {
  if (!text.toLowerCase().includes("ciphertext")) return;
  for (const m of text.matchAll(/\{/g)) {
    const obj = tryParseObjectAt(text, m.index!);
    if (obj && typeof obj === "object" && !Array.isArray(obj)) keystoreFromObj(obj as Record<string, unknown>, m.index!, add);
  }
}

function keystoreFromObj(obj: Record<string, unknown>, index: number, add: Add) {
  const crypto = (obj.crypto ?? obj.Crypto) as Record<string, unknown> | undefined;
  if (!crypto || typeof crypto !== "object" || !("ciphertext" in crypto)) return;
  let address = typeof obj.address === "string" ? obj.address : "";
  address = /^[0-9a-fA-F]{40}$/.test(address) ? "0x" + address.toLowerCase() : "";
  const cipher = String(crypto.ciphertext ?? "");
  const ident = bytesToHex(sha256(new TextEncoder().encode(`${address}:${cipher}`))).slice(0, 32);
  add("keystore", ident, index, { address, kdf: String(crypto.kdf ?? ""), cipher: String(crypto.cipher ?? "") });
}

function btcFormat(a: string): string {
  if (a.startsWith("bc1p") || a.startsWith("tb1p")) return "p2tr";
  if (a.startsWith("bc1") || a.startsWith("tb1")) return "p2wpkh";
  if (a.startsWith("3")) return "p2sh";
  return "p2pkh";
}

function btcAddressOk(address: string): boolean {
  try {
    if (address.startsWith("bc1") || address.startsWith("tb1")) {
      const hrp = address.startsWith("tb1") ? "tb" : "bc";
      const lower = address.toLowerCase();
      let dec;
      let version = 0;
      try {
        dec = bech32.decode(lower as `${string}1${string}`, 120);
      } catch {
        dec = bech32m.decode(lower as `${string}1${string}`, 120);
      }
      if (dec.prefix !== hrp) return false;
      version = dec.words[0];
      const program = bech32.fromWords(dec.words.slice(1));
      void version;
      return program.length === 20 || program.length === 32;
    }
    const raw = b58check.decode(address);
    return raw.length === 21 && [0x00, 0x05, 0x6f, 0xc4].includes(raw[0]);
  } catch {
    return false;
  }
}

function extractWatchAddresses(text: string, add: Add) {
  let btcKept = 0;
  for (const m of text.matchAll(BTC_ADDR)) {
    if (btcKept >= 12) break;
    const token = m[0];
    if (!btcAddressOk(token)) continue;
    add("watch_address", token, m.index!, { chain: "bitcoin", network: token.startsWith("tb1") ? "testnet" : "mainnet", format: btcFormat(token) });
    btcKept++;
  }
  let ethKept = 0;
  for (const m of text.matchAll(ETH_ADDR)) {
    if (ethKept >= 12) break;
    const checked = ethAddressValid(m[0]);
    if (!checked) continue;
    const [address, verification] = checked;
    const win = windowOf(text, m.index!, m.index! + m[0].length);
    if (verification !== "checksum_ok" && !/ethereum|\beth\b|address|wallet/i.test(win)) continue;
    add("watch_address", address, m.index!, { chain: "ethereum", network: "mainnet", format: "eip55", verification });
    ethKept++;
  }
}

function extractJson(text: string, add: Add) {
  const stripped = text.trimStart();
  if (!stripped.startsWith("{") && !stripped.startsWith("[")) return;
  let obj: unknown;
  try {
    obj = JSON.parse(text);
  } catch {
    return;
  }
  walkJson(obj, add, "");
}

function walkJson(obj: unknown, add: Add, keyName: string) {
  if (obj && typeof obj === "object" && !Array.isArray(obj)) {
    for (const [k, v] of Object.entries(obj)) walkJson(v, add, k);
    return;
  }
  if (Array.isArray(obj)) {
    if ((obj.length === 32 || obj.length === 64) && obj.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
      const blob = Uint8Array.from(obj as number[]);
      if (blob.length === 64) {
        const d = decodeSolKeypair(blob);
        if (d) add("sol_keypair", bytesToHex(d.seed), 0, { seed_hex: bytesToHex(d.seed), address: d.address, encoding: "json-array" });
      } else if (SOL_POS.test(keyName)) {
        const address = decodeSolSeed(blob);
        if (address) add("sol_keypair", bytesToHex(blob), 0, { seed_hex: bytesToHex(blob), address, seed_only: true });
      }
    }
    for (const item of obj) walkJson(item, add, keyName);
    return;
  }
  if (typeof obj === "string" && /private|secret|priv/i.test(keyName)) {
    const body = obj.trim();
    const hexbody = body.replace(/^0x/, "");
    if (/^[0-9a-fA-F]{64}$/.test(hexbody)) {
      if (validScalar(hexToBytes(hexbody))) add("eth_key", body, 0, { priv_hex: hexbody.toLowerCase() });
    } else {
      const wif = decodeWif(body);
      if (wif) add("wif", body, 0, { priv_hex: bytesToHex(wif.raw), compressed: wif.compressed, network: wif.network });
      else {
        const raw = decodeBase58(body);
        const d = raw.length === 64 ? decodeSolKeypair(raw) : null;
        if (d) add("sol_keypair", body, 0, { seed_hex: bytesToHex(d.seed), address: d.address });
      }
    }
  }
}

