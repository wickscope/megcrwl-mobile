/** Validate secrets and derive public addresses. No network and no signing. */
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { hmac } from "@noble/hashes/hmac.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { ripemd160 } from "@noble/hashes/legacy.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { base58, bech32, bech32m, createBase58check } from "@scure/base";
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";

export const WORDSET: ReadonlySet<string> = new Set(wordlist);
export const LENGTHS = [24, 21, 18, 15, 12] as const;

const b58check = createBase58check(sha256);
const enc = new TextEncoder();
const N = secp256k1.Point.Fn.ORDER;

export type AddressHit = {
  chain: "bitcoin" | "ethereum" | "solana";
  network: "mainnet" | "testnet";
  format: string;
  path: string;
  address: string;
  passphrase: string;
};

export type Script = "p2pkh" | "p2sh-p2wpkh" | "p2wpkh" | "p2tr";

const XKEY_META: Record<string, { version: string; priv: boolean; script: Script; network: "mainnet" | "testnet" }> = {
  xprv: { version: "0488ade4", priv: true, script: "p2pkh", network: "mainnet" },
  xpub: { version: "0488b21e", priv: false, script: "p2pkh", network: "mainnet" },
  yprv: { version: "049d7878", priv: true, script: "p2sh-p2wpkh", network: "mainnet" },
  ypub: { version: "049d7cb2", priv: false, script: "p2sh-p2wpkh", network: "mainnet" },
  zprv: { version: "04b2430c", priv: true, script: "p2wpkh", network: "mainnet" },
  zpub: { version: "04b24746", priv: false, script: "p2wpkh", network: "mainnet" },
  tprv: { version: "04358394", priv: true, script: "p2pkh", network: "testnet" },
  tpub: { version: "043587cf", priv: false, script: "p2pkh", network: "testnet" },
  uprv: { version: "044a4e28", priv: true, script: "p2sh-p2wpkh", network: "testnet" },
  upub: { version: "044a5262", priv: false, script: "p2sh-p2wpkh", network: "testnet" },
  vprv: { version: "045f18bc", priv: true, script: "p2wpkh", network: "testnet" },
  vpub: { version: "045f1cf6", priv: false, script: "p2wpkh", network: "testnet" },
};
export const XKEY_PREFIXES = Object.keys(XKEY_META);

export function fingerprint(...parts: Uint8Array[]): string {
  const chunks: Uint8Array[] = [];
  for (const p of parts) chunks.push(p, new Uint8Array([0]));
  return bytesToHex(sha256(concatBytes(...chunks))).slice(0, 24);
}

export function validScalar(raw: Uint8Array): boolean {
  if (raw.length !== 32) return false;
  const v = BigInt("0x" + bytesToHex(raw));
  return v >= 1n && v < N;
}

export function bip39Valid(phrase: string): boolean {
  try {
    return validateMnemonic(phrase, wordlist);
  } catch {
    return false;
  }
}

// ---- Electrum v2 --------------------------------------------------------

function electrumNormalize(phrase: string): string {
  return phrase
    .normalize("NFKD")
    .toLowerCase()
    .replace(/[\u0300-\u036f]/g, "")
    .split(/\s+/)
    .filter(Boolean)
    .join(" ");
}

export type ElectrumType = "segwit" | "standard" | "segwit_2fa" | "standard_2fa";

export function electrumV2Type(phrase: string): ElectrumType | null {
  const digest = bytesToHex(hmac(sha512, enc.encode("Seed version"), enc.encode(electrumNormalize(phrase))));
  if (digest.startsWith("100")) return "segwit";
  if (digest.startsWith("01")) return "standard";
  if (digest.startsWith("102")) return "segwit_2fa";
  if (digest.startsWith("101")) return "standard_2fa";
  return null;
}

// ---- Address encoders ---------------------------------------------------

const hash160 = (b: Uint8Array) => ripemd160(sha256(b));

function btcVersions(network: string): { p2pkh: number; p2sh: number; hrp: string } {
  return network === "testnet" ? { p2pkh: 0x6f, p2sh: 0xc4, hrp: "tb" } : { p2pkh: 0x00, p2sh: 0x05, hrp: "bc" };
}

function pubBytes(priv: Uint8Array, compressed: boolean): Uint8Array {
  return secp256k1.getPublicKey(priv, compressed);
}

function taggedHash(tag: string, ...msgs: Uint8Array[]): Uint8Array {
  const t = sha256(enc.encode(tag));
  return sha256(concatBytes(t, t, ...msgs));
}

function taprootProgram(compressedPub: Uint8Array): Uint8Array {
  let P = secp256k1.Point.fromBytes(compressedPub);
  if (P.toAffine().y % 2n === 1n) P = P.negate();
  const x = P.toBytes(true).slice(1);
  const t = BigInt("0x" + bytesToHex(taggedHash("TapTweak", x))) % N;
  const Q = P.add(secp256k1.Point.BASE.multiply(t));
  return Q.toBytes(true).slice(1);
}

export function encodeScript(compressedPub: Uint8Array, script: Script, network: string): string {
  const v = btcVersions(network);
  if (script === "p2pkh") return b58check.encode(concatBytes(new Uint8Array([v.p2pkh]), hash160(compressedPub)));
  if (script === "p2wpkh") return bech32.encode(v.hrp, [0, ...bech32.toWords(hash160(compressedPub))]);
  if (script === "p2sh-p2wpkh") {
    const redeem = concatBytes(new Uint8Array([0x00, 0x14]), hash160(compressedPub));
    return b58check.encode(concatBytes(new Uint8Array([v.p2sh]), hash160(redeem)));
  }
  return bech32m.encode(v.hrp, [1, ...bech32m.toWords(taprootProgram(compressedPub))]);
}

export function checksumEth(address: string): string {
  const body = address.toLowerCase().replace(/^0x/, "");
  const hashed = bytesToHex(keccak_256(enc.encode(body)));
  let out = "";
  for (let i = 0; i < body.length; i++) out += parseInt(hashed[i], 16) >= 8 ? body[i].toUpperCase() : body[i];
  return "0x" + out;
}

export function ethAddressFromPub(compressedPub: Uint8Array): string {
  const uncompressed = secp256k1.Point.fromBytes(compressedPub).toBytes(false);
  const h = keccak_256(uncompressed.slice(1));
  return checksumEth(bytesToHex(h.slice(12)));
}

export function ethAddressValid(token: string): [string, string] | null {
  const m = /^(?:0x)?([0-9a-fA-F]{40})$/.exec(token.trim());
  if (!m) return null;
  const body = m[1];
  const checksummed = checksumEth(body);
  if (body.toLowerCase() !== body && body.toUpperCase() !== body) {
    if ("0x" + body !== checksummed && body !== checksummed.slice(2)) return null;
    return [checksummed, "checksum_ok"];
  }
  return [checksummed, "structurally_valid"];
}

const solAddress = (pub: Uint8Array) => base58.encode(pub);

// ---- Keys → addresses ---------------------------------------------------

function hit(
  chain: AddressHit["chain"],
  network: AddressHit["network"],
  format: string,
  path: string,
  address: string,
  passphrase = "",
): AddressHit {
  return { chain, network, format, path, address, passphrase };
}

export function addressesFromSecp256k1(
  raw: Uint8Array,
  o: { compressed: boolean; network?: string; path?: string; formats?: Script[]; includeEth?: boolean },
): AddressHit[] {
  if (!validScalar(raw)) return [];
  const network = (o.network ?? "mainnet") as AddressHit["network"];
  const path = o.path ?? "m";
  const includeEth = o.includeEth ?? true;
  const wanted: Script[] = o.formats ?? (o.compressed ? ["p2pkh", "p2sh-p2wpkh", "p2wpkh", "p2tr"] : ["p2pkh"]);
  const pub = pubBytes(raw, o.compressed);
  const v = btcVersions(network);
  const hits: AddressHit[] = [];
  if (wanted.includes("p2pkh"))
    hits.push(hit("bitcoin", network, "p2pkh", path, b58check.encode(concatBytes(new Uint8Array([v.p2pkh]), hash160(pub)))));
  if (o.compressed && wanted.includes("p2wpkh")) hits.push(hit("bitcoin", network, "p2wpkh", path, encodeScript(pub, "p2wpkh", network)));
  if (o.compressed && wanted.includes("p2sh-p2wpkh"))
    hits.push(hit("bitcoin", network, "p2sh-p2wpkh", path, encodeScript(pub, "p2sh-p2wpkh", network)));
  if (o.compressed && wanted.includes("p2tr")) hits.push(hit("bitcoin", network, "p2tr", path, encodeScript(pub, "p2tr", network)));
  if (includeEth && network === "mainnet") {
    hits.push(hit("ethereum", "mainnet", "eip55", path !== "m" ? path : "secp256k1", ethAddressFromPub(pubBytes(raw, true))));
  }
  return hits;
}

export function decodeWif(token: string): { raw: Uint8Array; compressed: boolean; network: "mainnet" | "testnet" } | null {
  let payload: Uint8Array;
  try {
    payload = b58check.decode(token);
  } catch {
    return null;
  }
  const version = payload[0];
  const network = version === 0x80 ? "mainnet" : version === 0xef ? "testnet" : null;
  if (!network) return null;
  let raw: Uint8Array;
  let compressed: boolean;
  if (payload.length === 34 && payload[33] === 0x01) {
    raw = payload.slice(1, 33);
    compressed = true;
  } else if (payload.length === 33) {
    raw = payload.slice(1, 33);
    compressed = false;
  } else return null;
  if (!validScalar(raw)) return null;
  return { raw, compressed, network };
}

export function decodeMini(token: string): Uint8Array | null {
  if (!token.startsWith("S") || token.length < 22 || token.length > 30) return null;
  if (sha256(enc.encode(token + "?"))[0] !== 0x00) return null;
  const raw = sha256(enc.encode(token));
  return validScalar(raw) ? raw : null;
}

export function decodeBase58(token: string): Uint8Array {
  try {
    return base58.decode(token);
  } catch {
    return new Uint8Array();
  }
}

export function decodeSolKeypair(blob: Uint8Array): { seed: Uint8Array; address: string } | null {
  if (blob.length !== 64) return null;
  const seed = blob.slice(0, 32);
  const pub = blob.slice(32);
  let derived: Uint8Array;
  try {
    derived = ed25519.getPublicKey(seed);
  } catch {
    return null;
  }
  if (bytesToHex(derived) !== bytesToHex(pub)) return null;
  return { seed, address: solAddress(derived) };
}

export function decodeSolSeed(seed: Uint8Array): string | null {
  if (seed.length !== 32) return null;
  try {
    return solAddress(ed25519.getPublicKey(seed));
  } catch {
    return null;
  }
}

const range = (count: number) => Array.from({ length: Math.max(1, Math.min(count, 20)) }, (_, i) => i);
const H = 0x80000000;

function slip10Ed25519(seed: Uint8Array, path: number[]): Uint8Array {
  let I = hmac(sha512, enc.encode("ed25519 seed"), seed);
  let k = I.slice(0, 32);
  let c = I.slice(32);
  for (const index of path) {
    const data = concatBytes(new Uint8Array([0]), k, new Uint8Array([(index + H) >>> 24, ((index + H) >>> 16) & 255, ((index + H) >>> 8) & 255, (index + H) & 255]));
    I = hmac(sha512, c, data);
    k = I.slice(0, 32);
    c = I.slice(32);
  }
  return k;
}

function derivePath(root: HDKey, path: string): HDKey {
  return root.derive(path);
}

const pubOf = (node: HDKey): Uint8Array => {
  if (!node.publicKey) throw new Error("no public key");
  return node.publicKey;
};

export function addressesFromMnemonic(phrase: string, passphrases: string[], count: number): AddressHit[] {
  const phrases = [""];
  for (const extra of passphrases) if (extra && !phrases.includes(extra)) phrases.push(extra);
  const tried = phrases.slice(0, 3);
  const indexes = range(count);
  const hits: AddressHit[] = [];
  for (const passphrase of tried) {
    const seed = mnemonicToSeedSync(phrase, passphrase);
    const root = HDKey.fromMasterSeed(seed);
    const specs: [Script, string][] = [
      ["p2pkh", "m/44'/0'/0'/0"],
      ["p2sh-p2wpkh", "m/49'/0'/0'/0"],
      ["p2wpkh", "m/84'/0'/0'/0"],
      ["p2tr", "m/86'/0'/0'/0"],
    ];
    const bases = specs.map(([script, base]) => ({ script, base, node: derivePath(root, base) }));
    const eth = derivePath(root, "m/44'/60'/0'/0");
    for (const i of indexes) {
      for (const { script, base, node } of bases) {
        hits.push(hit("bitcoin", "mainnet", script, `${base}/${i}`, encodeScript(pubOf(node.deriveChild(i)), script, "mainnet"), passphrase));
      }
      hits.push(hit("ethereum", "mainnet", "eip55", `m/44'/60'/0'/0/${i}`, ethAddressFromPub(pubOf(eth.deriveChild(i))), passphrase));
    }
    const change = [
      ["p2pkh", "m/44'/0'/0'/1"],
      ["p2wpkh", "m/84'/0'/0'/1"],
    ] as const;
    for (const [script, base] of change) {
      hits.push(hit("bitcoin", "mainnet", script, `${base}/0`, encodeScript(pubOf(derivePath(root, base).deriveChild(0)), script, "mainnet"), passphrase));
    }
    for (let account = 0; account < Math.max(1, count); account++) {
      const sk = slip10Ed25519(seed, [44, 501, account, 0]);
      hits.push(hit("solana", "mainnet", "ed25519", `m/44'/501'/${account}'/0'`, solAddress(ed25519.getPublicKey(sk)), passphrase));
    }
  }
  return hits;
}

export function addressesFromElectrum(phrase: string, kind: ElectrumType, count: number): AddressHit[] {
  if (kind.endsWith("2fa")) return [];
  const seed = pbkdf2(sha512, enc.encode(electrumNormalize(phrase)), enc.encode("electrum"), { c: 2048, dkLen: 64 });
  const root = HDKey.fromMasterSeed(seed);
  const segwit = kind === "segwit";
  return range(count).map((i) => {
    const node = segwit ? root.derive(`m/0'/0/${i}`) : root.derive(`m/0/${i}`);
    return hit("bitcoin", "mainnet", segwit ? "p2wpkh" : "p2pkh", segwit ? `m/0'/0/${i}` : `m/0/${i}`, encodeScript(pubOf(node), segwit ? "p2wpkh" : "p2pkh", "mainnet"));
  });
}

// ---- Extended keys ------------------------------------------------------

type XKey = { node: HDKey; priv: boolean; script: Script; network: "mainnet" | "testnet"; prefix: string; depth: number };

export function normalizeXkey(token: string): XKey | null {
  const prefix = token.slice(0, 4);
  const meta = XKEY_META[prefix];
  if (!meta) return null;
  let payload: Uint8Array;
  try {
    payload = b58check.decode(token);
  } catch {
    return null;
  }
  if (payload.length !== 78 || bytesToHex(payload.slice(0, 4)) !== meta.version) return null;
  const swapped = payload.slice();
  swapped.set(hexToBytes(meta.priv ? "0488ade4" : "0488b21e"), 0);
  try {
    const node = HDKey.fromExtendedKey(b58check.encode(swapped));
    return { node, priv: meta.priv, script: meta.script, network: meta.network, prefix, depth: node.depth };
  } catch {
    return null;
  }
}

export function xkeyIdentity(token: string): string | null {
  const x = normalizeXkey(token);
  if (!x) return null;
  const chain = x.node.chainCode;
  if (!x.node.publicKey || !chain) return null;
  return fingerprint(enc.encode("xkey"), x.node.publicKey, chain, new Uint8Array([x.depth]), enc.encode(x.script), enc.encode(x.network));
}

export function addressesFromXkey(token: string, count: number): { hits: AddressHit[]; priv: boolean } | null {
  const x = normalizeXkey(token);
  if (!x) return null;
  const { node, priv, script, network, prefix, depth } = x;
  const hits: AddressHit[] = [];
  const indexes = range(count);
  const add = (n: HDKey, path: string, s: Script) => {
    try {
      hits.push(hit("bitcoin", network, s, path, encodeScript(pubOf(n), s, network)));
    } catch {
      /* skip */
    }
  };
  if (depth === 0 && priv && network === "mainnet" && prefix === "xprv") {
    const specs: [string, Script][] = [
      ["m/44'/0'/0'/0", "p2pkh"],
      ["m/49'/0'/0'/0", "p2sh-p2wpkh"],
      ["m/84'/0'/0'/0", "p2wpkh"],
      ["m/86'/0'/0'/0", "p2tr"],
    ];
    for (const [base, s] of specs) {
      try {
        const cursor = node.derive(base);
        for (const i of indexes) add(cursor.deriveChild(i), `${base}/${i}`, s);
      } catch {
        /* skip */
      }
    }
    try {
      const cursor = node.derive("m/44'/60'/0'/0");
      for (const i of indexes) hits.push(hit("ethereum", "mainnet", "eip55", `m/44'/60'/0'/0/${i}`, ethAddressFromPub(pubOf(cursor.deriveChild(i)))));
    } catch {
      /* skip */
    }
  } else if (depth >= 5) {
    add(node, "(extended key)", script);
  } else {
    try {
      if (depth <= 3) {
        const external = node.deriveChild(0);
        for (const i of indexes) add(external.deriveChild(i), `m/0/${i} relative`, script);
      } else {
        for (const i of indexes) add(node.deriveChild(i), `m/${i} relative`, script);
      }
    } catch {
      /* hardened derivation needed */
    }
  }
  return { hits, priv };
}
