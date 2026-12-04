/** Parse GitHub repo links (any owner) and fetch public file contents for scanning.
 * No API token lives in this client. Public repos only; rate-limited without auth. */

import { MAX_FILE_BYTES, bytesToText } from "./scan.ts";

export type RepoRef = { owner: string; repo: string; url: string };

export type FetchedFile = { name: string; text: string };

export type CrawlProgress = {
  phase: "resolve" | "tree" | "files" | "done";
  repoIndex: number;
  repoTotal: number;
  repoLabel: string;
  filesFetched: number;
  message: string;
};

export type CrawlResult = {
  files: FetchedFile[];
  warnings: string[];
  reposTried: number;
  reposOk: number;
};

/** Same extensions the CLI scans by default. */
const SCAN_EXTENSIONS = new Set([
  ".txt",
  ".json",
  ".csv",
  ".log",
  ".bak",
  ".backup",
  ".old",
  ".orig",
  ".wallet",
  ".keystore",
  ".seed",
  ".priv",
  ".key",
  ".keys",
  ".dat",
  ".dump",
  ".dmp",
  ".text",
  ".tsv",
]);
const NAME_HINTS = ["backup", "wallet", "seed", "mnemonic", "keystore", "private"];
const HINT_EXTENSIONS = new Set([
  ...SCAN_EXTENSIONS,
  ".md",
  ".html",
  ".htm",
  ".conf",
  ".cfg",
  ".ini",
  ".yml",
  ".yaml",
  ".xml",
  "",
]);
const SKIP_DIR_PARTS = new Set([
  ".git",
  "node_modules",
  "__pycache__",
  ".venv",
  "venv",
  "dist",
  ".next",
  ".cache",
]);

const REPO_URL_RE =
  /(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/gi;
const OWNER_REPO_RE = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/;

const DEFAULT_MAX_REPOS = 40;
const DEFAULT_MAX_FILES_PER_REPO = 60;
const DEFAULT_MAX_FILES_TOTAL = 400;

export function parseRepoLinks(text: string): RepoRef[] {
  const seen = new Set<string>();
  const out: RepoRef[] = [];

  const add = (owner: string, repo: string) => {
    const o = owner.trim();
    const r = repo.trim().replace(/\.git$/i, "");
    if (!o || !r) return;
    if (o.toLowerCase() === "orgs" || o.toLowerCase() === "settings") return;
    if (r.toLowerCase() === "settings" || r.toLowerCase() === "issues") return;
    const key = `${o.toLowerCase()}/${r.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ owner: o, repo: r, url: `https://github.com/${o}/${r}` });
  };

  for (const m of text.matchAll(REPO_URL_RE)) add(m[1], m[2]);

  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim().replace(/^[,\s]+|[,\s]+$/g, "");
    if (!line || line.startsWith("#")) continue;
    // Skip CSV headers / noise
    if (/^url$/i.test(line) || /^link$/i.test(line) || /^repo$/i.test(line)) continue;
    const bare = line.replace(/^["']|["']$/g, "");
    if (/github\.com/i.test(bare)) continue; // already caught by REPO_URL_RE
    const m = bare.match(OWNER_REPO_RE);
    if (m) add(m[1], m[2]);
  }

  return out;
}

/** True when the text looks like a batch of GitHub repo links rather than a wallet backup. */
export function looksLikeRepoBatch(text: string): boolean {
  const refs = parseRepoLinks(text);
  if (refs.length === 0) return false;
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
  if (lines.length === 0) return false;
  // If we found at least one repo and most non-empty lines are link-like, treat as a batch.
  let linkish = 0;
  for (const line of lines) {
    if (/github\.com/i.test(line) || OWNER_REPO_RE.test(line.replace(/^["']|["']$/g, ""))) linkish += 1;
  }
  return refs.length >= 1 && linkish / lines.length >= 0.5;
}

function shouldScanPath(path: string): boolean {
  const parts = path.split("/");
  if (parts.some((p) => SKIP_DIR_PARTS.has(p) || p.startsWith("."))) return false;
  const base = parts[parts.length - 1] ?? "";
  if (!base || base.startsWith(".")) return false;
  const dot = base.lastIndexOf(".");
  const ext = dot >= 0 ? base.slice(dot).toLowerCase() : "";
  if (SCAN_EXTENSIONS.has(ext)) return true;
  const lower = base.toLowerCase();
  if (NAME_HINTS.some((h) => lower.includes(h)) && HINT_EXTENSIONS.has(ext)) return true;
  return false;
}

type GhRepo = { default_branch?: string; private?: boolean; message?: string };
type GhTree = {
  truncated?: boolean;
  tree?: { path?: string; type?: string; size?: number }[];
  message?: string;
};

async function ghJson<T>(url: string, fetchImpl: typeof fetch): Promise<{ ok: boolean; status: number; body: T | null; text: string }> {
  const res = await fetchImpl(url, {
    headers: {
      Accept: "application/vnd.github+json",
      "User-Agent": "megCRWL-mobile",
    },
  });
  const text = await res.text();
  let body: T | null = null;
  try {
    body = text ? (JSON.parse(text) as T) : null;
  } catch {
    body = null;
  }
  return { ok: res.ok, status: res.status, body, text };
}

export async function crawlRepos(
  refs: RepoRef[],
  opts: {
    fetchImpl?: typeof fetch;
    maxRepos?: number;
    maxFilesPerRepo?: number;
    maxFilesTotal?: number;
    onProgress?: (p: CrawlProgress) => void;
  } = {},
): Promise<CrawlResult> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const maxRepos = opts.maxRepos ?? DEFAULT_MAX_REPOS;
  const maxFilesPerRepo = opts.maxFilesPerRepo ?? DEFAULT_MAX_FILES_PER_REPO;
  const maxFilesTotal = opts.maxFilesTotal ?? DEFAULT_MAX_FILES_TOTAL;
  const warnings: string[] = [];
  const files: FetchedFile[] = [];
  const slice = refs.slice(0, maxRepos);
  if (refs.length > maxRepos) warnings.push(`Only the first ${maxRepos} repos were crawled.`);

  let reposOk = 0;
  for (let i = 0; i < slice.length; i++) {
    const ref = slice[i];
    const label = `${ref.owner}/${ref.repo}`;
    opts.onProgress?.({
      phase: "resolve",
      repoIndex: i + 1,
      repoTotal: slice.length,
      repoLabel: label,
      filesFetched: files.length,
      message: `Resolving ${label} (${i + 1}/${slice.length})…`,
    });

    const meta = await ghJson<GhRepo>(`https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}`, fetchImpl);
    if (meta.status === 403 || meta.status === 429) {
      warnings.push("GitHub rate limit hit. Wait a bit, or try fewer repos. No API key is stored in this app.");
      break;
    }
    if (meta.status === 404 || !meta.ok || !meta.body?.default_branch) {
      warnings.push(`Skipped ${label}: not found or not public.`);
      continue;
    }
    if (meta.body.private) {
      warnings.push(`Skipped ${label}: private repos are not fetched from the browser.`);
      continue;
    }
    const branch = meta.body.default_branch;

    opts.onProgress?.({
      phase: "tree",
      repoIndex: i + 1,
      repoTotal: slice.length,
      repoLabel: label,
      filesFetched: files.length,
      message: `Listing ${label}…`,
    });

    const tree = await ghJson<GhTree>(
      `https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
      fetchImpl,
    );
    if (tree.status === 403 || tree.status === 429) {
      warnings.push("GitHub rate limit hit while listing trees.");
      break;
    }
    if (!tree.ok || !tree.body?.tree) {
      warnings.push(`Skipped ${label}: could not list files.`);
      continue;
    }
    if (tree.body.truncated) warnings.push(`${label}: file list was truncated by GitHub.`);

    const candidates = (tree.body.tree || [])
      .filter((n) => n.type === "blob" && typeof n.path === "string" && shouldScanPath(n.path))
      .filter((n) => (n.size ?? 0) <= MAX_FILE_BYTES)
      .slice(0, maxFilesPerRepo);

    let gotAny = false;
    for (const node of candidates) {
      if (files.length >= maxFilesTotal) {
        warnings.push(`Stopped after ${maxFilesTotal} files.`);
        return { files, warnings, reposTried: slice.length, reposOk };
      }
      const path = node.path!;
      opts.onProgress?.({
        phase: "files",
        repoIndex: i + 1,
        repoTotal: slice.length,
        repoLabel: label,
        filesFetched: files.length,
        message: `Fetching ${label} (${files.length} files)…`,
      });
      try {
        const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/${encodeURIComponent(branch)}/${path
          .split("/")
          .map(encodeURIComponent)
          .join("/")}`;
        const res = await fetchImpl(rawUrl);
        if (!res.ok) continue;
        const buf = new Uint8Array(await res.arrayBuffer());
        if (buf.length > MAX_FILE_BYTES) continue;
        const text = bytesToText(buf);
        if (text === null) continue;
        files.push({ name: `${label}/${path}`, text });
        gotAny = true;
      } catch {
        // skip unreadable file
      }
    }
    if (gotAny) reposOk += 1;
    else warnings.push(`${label}: no scannable files found.`);
  }

  opts.onProgress?.({
    phase: "done",
    repoIndex: slice.length,
    repoTotal: slice.length,
    repoLabel: "",
    filesFetched: files.length,
    message: `Fetched ${files.length} file${files.length === 1 ? "" : "s"} from ${reposOk} repo${reposOk === 1 ? "" : "s"}.`,
  });

  return { files, warnings, reposTried: slice.length, reposOk };
}
