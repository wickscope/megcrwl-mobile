/** Crawl the user's own PUBLIC GitHub repos (any account), matching the PC CLI's file coverage.
 * Optional on-device PAT raises rate limits / allows private, but public works with no token. */

import { MAX_FILE_BYTES, bytesToText } from "./scan.ts";

export type RepoRef = { owner: string; repo: string; url: string; private?: boolean; defaultBranch?: string };
export type FetchedFile = { name: string; text: string; branch?: string };

export type RepoStatus = {
  label: string;
  status: "scanned" | "empty" | "private-or-missing" | "rate-limited" | "error";
  filesScanned: number;
  truncated?: boolean;
};

export type CrawlProgress = {
  phase: "list" | "resolve" | "tree" | "files" | "wait" | "done";
  repoIndex: number;
  repoTotal: number;
  repoLabel: string;
  filesFetched: number;
  percent: number;
  message: string;
};

export type CrawlResult = {
  files: FetchedFile[];
  warnings: string[];
  reposTried: number;
  reposOk: number;
  statuses: RepoStatus[];
  rateLimited: boolean;
  historyNote: string;
};

/** PC CLI default scan extensions. */
const SCAN_EXTENSIONS = new Set([
  ".txt", ".json", ".csv", ".log", ".bak", ".backup", ".old", ".orig",
  ".wallet", ".keystore", ".seed", ".priv", ".key", ".keys", ".dat",
  ".dump", ".dmp", ".text", ".tsv",
  // superset kept from earlier work (still safe, never fewer than PC)
  ".env", ".pem", ".asc",
]);
/** PC CLI NAME_HINTS. */
const NAME_HINTS = ["backup", "wallet", "seed", "mnemonic", "keystore", "private", "secret", "phrase", "credential"];
/** PC CLI HINT_EXTENSIONS = SCAN_EXTENSIONS + these. */
const HINT_EXTENSIONS = new Set([
  ...SCAN_EXTENSIONS, ".md", ".html", ".htm", ".conf", ".cfg", ".ini", ".yml", ".yaml", ".xml", "",
  ".js", ".ts", ".py", ".sh",
]);
/** PC CLI SKIP_DIRS (+ a few build dirs that never hold wallet backups). */
const SKIP_DIR_PARTS = new Set([
  ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", ".next",
  "proc", "sys", "dev", ".cache", "vendor", "target", "build", "out", "coverage",
]);

const OWNER = "[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})";
const REPO = "[A-Za-z0-9_.-]+?";
const REPO_URL_RE = new RegExp(`(?:https?://)?(?:www\\.)?github\\.com/(${OWNER})/(${REPO})(?:\\.git)?(?=[/?#\\s]|$)`, "gi");
const OWNER_REPO_RE = new RegExp(`^(${OWNER})/(${REPO})(?:\\.git)?/?$`);

const DEFAULT_MAX_FILES_PER_REPO = 3000;
const DEFAULT_MAX_FILES_TOTAL = 20000;

export const HISTORY_NOTE =
  "Scans the default-branch working tree (HEAD), the same files the PC CLI sees after a clone. Neither tool scans git history (the CLI skips .git).";

/** Strip a UTF-8 BOM and normalize line endings so Windows-made TXT lists parse cleanly. */
function normalizeInput(text: string): string {
  return text.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
}

export function parseRepoLinks(text: string): RepoRef[] {
  const src = normalizeInput(text);
  const seen = new Set<string>();
  const out: RepoRef[] = [];
  const blockedOwners = new Set(["orgs", "settings", "topics", "features", "marketplace", "about", "pricing", "login", "signup", "sponsors", "collections"]);
  const blockedRepos = new Set(["settings", "issues", "pulls", "actions", "wiki", "security", "pulse", "projects", "tree", "blob", "commit", "commits", "releases", "tags", "branches"]);
  const add = (owner: string, repo: string) => {
    const o = owner.trim();
    let r = repo.trim().replace(/\.git$/i, "").replace(/\/+$/, "");
    r = r.split(/[?#]/)[0];
    if (!o || !r) return;
    if (blockedOwners.has(o.toLowerCase())) return;
    if (blockedRepos.has(r.toLowerCase())) return;
    const key = `${o.toLowerCase()}/${r.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ owner: o, repo: r, url: `https://github.com/${o}/${r}` });
  };
  // URLs anywhere in the text (also inside a line with other content).
  for (const m of src.matchAll(REPO_URL_RE)) add(m[1], m[2]);
  // One bare owner/repo per line.
  for (const raw of src.split("\n")) {
    let line = raw.trim().replace(/^[,\s"']+|[,\s"']+$/g, "");
    if (!line || line.startsWith("#")) continue;
    if (/^(url|link|repo|repository|name|full_name)$/i.test(line)) continue;
    if (/github\.com/i.test(line)) continue; // already handled by URL pass
    // allow a trailing comment, then take the first whitespace/comma-separated token
    line = line.split(/\s+#/)[0].trim();
    const token = line.split(/[\s,]+/)[0] ?? line;
    const m = token.match(OWNER_REPO_RE);
    if (m) add(m[1], m[2]);
  }
  return out;
}

export function looksLikeRepoBatch(text: string): boolean {
  const src = normalizeInput(text);
  const refs = parseRepoLinks(src);
  if (refs.length === 0) return false;
  const lines = src.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  if (!lines.length) return false;
  let linkish = 0;
  for (const line of lines) {
    const bare = line.replace(/^[,\s"']+|[,\s"']+$/g, "");
    const tok = bare.split(/\s+#/)[0].trim().split(/[\s,]+/)[0] ?? "";
    if (/github\.com/i.test(bare) || OWNER_REPO_RE.test(tok)) linkish += 1;
  }
  // Lenient: a batch dominated by repo lines, OR several repos parsed and no obvious prose.
  return linkish / lines.length >= 0.4 || refs.length >= 3;
}

function shouldScanPath(path: string): boolean {
  const parts = path.split("/");
  const dirs = parts.slice(0, -1);
  if (dirs.some((p) => SKIP_DIR_PARTS.has(p) || (p.startsWith(".") && p !== ".github"))) return false;
  const base = parts[parts.length - 1] ?? "";
  if (!base) return false;
  // PC skips dotfiles by name (name.startswith(".")) — but keep .env family, a common leak.
  if (base.startsWith(".") && !base.toLowerCase().startsWith(".env")) return false;
  const dot = base.lastIndexOf(".");
  const ext = dot > 0 ? base.slice(dot).toLowerCase() : "";
  if (SCAN_EXTENSIONS.has(ext)) return true;
  const lower = base.toLowerCase();
  if (NAME_HINTS.some((h) => lower.includes(h)) && HINT_EXTENSIONS.has(ext)) return true;
  return false;
}

type FetchImpl = typeof fetch;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function ghFetch(
  url: string,
  fetchImpl: FetchImpl,
  token: string | undefined,
  onWait?: (msg: string) => void,
): Promise<Response> {
  for (let attempt = 0; attempt < 10; attempt++) {
    const headers: Record<string, string> = {
      Accept: "application/vnd.github+json",
      "User-Agent": "megCRWL-mobile",
      "X-GitHub-Api-Version": "2022-11-28",
    };
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetchImpl(url, { headers });
    if (res.status !== 403 && res.status !== 429) return res;
    const remaining = res.headers.get("X-RateLimit-Remaining");
    const reset = res.headers.get("X-RateLimit-Reset");
    const retryAfter = res.headers.get("Retry-After");
    // Only a true rate-limit (remaining 0) or Retry-After should make us wait; a plain 403 (e.g. private) returns.
    if (remaining !== "0" && !retryAfter) return res;
    let waitMs = 0;
    if (retryAfter && /^\d+$/.test(retryAfter)) waitMs = Number(retryAfter) * 1000;
    else if (reset) waitMs = Math.max(0, Number(reset) * 1000 - Date.now()) + 1500;
    else waitMs = Math.min(60_000, 2000 * 2 ** attempt);
    waitMs = Math.min(Math.max(waitMs, 2000), 120_000);
    const until = new Date(Date.now() + waitMs);
    onWait?.(`Waiting for GitHub rate limit — resuming ~${until.toLocaleTimeString()}`);
    await sleep(waitMs);
  }
  const headers: Record<string, string> = { Accept: "application/vnd.github+json", "User-Agent": "megCRWL-mobile" };
  if (token) headers.Authorization = `Bearer ${token}`;
  return fetchImpl(url, { headers });
}

async function ghJson<T>(
  url: string,
  fetchImpl: FetchImpl,
  token: string | undefined,
  onWait?: (msg: string) => void,
): Promise<{ ok: boolean; status: number; body: T | null; link?: string | null }> {
  const res = await ghFetch(url, fetchImpl, token, onWait);
  const text = await res.text();
  let body: T | null = null;
  try {
    body = text ? (JSON.parse(text) as T) : null;
  } catch {
    body = null;
  }
  return { ok: res.ok, status: res.status, body, link: res.headers.get("Link") };
}

const nextLink = (link: string | null | undefined): string | null => {
  const m = link?.match(/<([^>]+)>;\s*rel="next"/);
  return m ? m[1] : null;
};

export async function listAccountRepos(
  login: string,
  opts: { token?: string; fetchImpl?: FetchImpl; includeForks?: boolean; onProgress?: (p: CrawlProgress) => void } = {},
): Promise<{ repos: RepoRef[]; warnings: string[] }> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const token = opts.token?.trim() || undefined;
  const warnings: string[] = [];
  const repos: RepoRef[] = [];
  const seen = new Set<string>();
  const user = login.trim().replace(/^@/, "");
  if (!user) return { repos, warnings: ["Enter a GitHub username or org."] };

  let url: string | null = `https://api.github.com/users/${encodeURIComponent(user)}/repos?per_page=100&type=all&sort=updated`;
  if (token) {
    const me = await ghJson<{ login?: string }>("https://api.github.com/user", fetchImpl, token, (m) =>
      opts.onProgress?.({ phase: "wait", repoIndex: 0, repoTotal: 0, repoLabel: "", filesFetched: 0, percent: 0, message: m }),
    );
    if (me.ok && me.body?.login && me.body.login.toLowerCase() === user.toLowerCase())
      url = "https://api.github.com/user/repos?per_page=100&affiliation=owner,collaborator,organization_member&sort=updated";
  }

  let page = 0;
  while (url) {
    page += 1;
    opts.onProgress?.({ phase: "list", repoIndex: repos.length, repoTotal: Math.max(repos.length, 1), repoLabel: user, filesFetched: 0, percent: 0, message: `Listing repos for ${user} (page ${page}, ${repos.length} so far)…` });
    const res = await ghJson<any[]>(url, fetchImpl, token, (m) => opts.onProgress?.({ phase: "wait", repoIndex: repos.length, repoTotal: Math.max(repos.length, 1), repoLabel: user, filesFetched: 0, percent: 0, message: m }));
    if (res.status === 404) {
      if (!url.includes("/orgs/")) {
        url = `https://api.github.com/orgs/${encodeURIComponent(user)}/repos?per_page=100&type=all&sort=updated`;
        continue;
      }
      warnings.push(`Account ${user} not found.`);
      break;
    }
    if (!res.ok || !Array.isArray(res.body)) {
      warnings.push(`Could not list repos for ${user} (HTTP ${res.status}).`);
      break;
    }
    for (const item of res.body) {
      const full = String(item.full_name || "");
      const [owner, repo] = full.split("/");
      if (!owner || !repo) continue;
      if (!opts.includeForks && item.fork) continue;
      const key = full.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      repos.push({ owner, repo, url: item.html_url || `https://github.com/${owner}/${repo}`, private: !!item.private, defaultBranch: item.default_branch });
    }
    url = nextLink(res.link);
  }
  return { repos, warnings };
}

type GhTreeNode = { path?: string; type?: string; size?: number; sha?: string };
type GhTree = { truncated?: boolean; tree?: GhTreeNode[]; message?: string };

/** When a recursive tree is truncated, walk subtrees (bounded) so we don't miss files. */
async function walkTruncated(
  owner: string,
  repo: string,
  ref: string,
  fetchImpl: FetchImpl,
  token: string | undefined,
  onWait: (m: string) => void,
  cap: number,
): Promise<GhTreeNode[]> {
  const files: GhTreeNode[] = [];
  const queue: string[] = [ref];
  let visited = 0;
  while (queue.length && files.length < cap && visited < 400) {
    const sha = queue.shift()!;
    visited += 1;
    const res = await ghJson<GhTree>(`https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(sha)}`, fetchImpl, token, onWait);
    if (!res.ok || !res.body?.tree) continue;
    for (const n of res.body.tree) {
      if (n.type === "blob" && typeof n.path === "string") files.push(n);
      else if (n.type === "tree" && n.sha && !SKIP_DIR_PARTS.has((n.path || "").split("/").pop() || "")) queue.push(n.sha);
    }
  }
  return files;
}

export async function crawlRepos(
  refs: RepoRef[],
  opts: {
    token?: string;
    fetchImpl?: FetchImpl;
    maxRepos?: number;
    maxFilesPerRepo?: number;
    maxFilesTotal?: number;
    onProgress?: (p: CrawlProgress) => void;
    onRepoComplete?: (info: { ref: RepoRef; files: FetchedFile[]; repoIndex: number; repoTotal: number }) => void | Promise<void>;
  } = {},
): Promise<CrawlResult> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const token = opts.token?.trim() || undefined;
  const maxRepos = opts.maxRepos ?? refs.length;
  const maxFilesPerRepo = opts.maxFilesPerRepo ?? DEFAULT_MAX_FILES_PER_REPO;
  const maxFilesTotal = opts.maxFilesTotal ?? DEFAULT_MAX_FILES_TOTAL;
  const warnings: string[] = [HISTORY_NOTE];
  const files: FetchedFile[] = [];
  const statuses: RepoStatus[] = [];
  const slice = refs.slice(0, maxRepos);
  if (refs.length > maxRepos) warnings.push(`Only the first ${maxRepos} repos were crawled.`);
  let reposOk = 0;
  let rateLimited = false;

  const onWait = (m: string) => {
    rateLimited = true;
    opts.onProgress?.({ phase: "wait", repoIndex: 0, repoTotal: slice.length, repoLabel: "", filesFetched: files.length, percent: slice.length ? Math.min(99, Math.round((reposOk / slice.length) * 100)) : 0, message: m });
  };
  const emit = (phase: CrawlProgress["phase"], repoIndex: number, repoLabel: string, message: string) => {
    const repoTotal = slice.length;
    const units = phase === "done" ? repoTotal : reposOk + (repoIndex > reposOk ? 0.5 : 0);
    const percent = repoTotal <= 0 ? 0 : phase === "done" ? 100 : Math.min(99, Math.round((units / repoTotal) * 100));
    opts.onProgress?.({ phase, repoIndex, repoTotal, repoLabel, filesFetched: files.length, percent, message });
  };

  for (let i = 0; i < slice.length; i++) {
    const ref = slice[i];
    const label = `${ref.owner}/${ref.repo}`;
    // Use HEAD so we need no per-repo metadata call (saves the scarce unauthenticated 60/hr budget).
    const branch = ref.defaultBranch || "HEAD";
    emit("tree", i + 1, label, `Reading ${label} (${i + 1}/${slice.length})…`);

    const tree = await ghJson<GhTree>(`https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/git/trees/${encodeURIComponent(branch)}?recursive=1`, fetchImpl, token, onWait);
    if (tree.status === 404 || tree.status === 403 || tree.status === 451) {
      statuses.push({ label, status: "private-or-missing", filesScanned: 0 });
      await opts.onRepoComplete?.({ ref, files: [], repoIndex: i + 1, repoTotal: slice.length });
      emit("files", i + 1, label, `${label}: private or not found — skipped`);
      continue;
    }
    if (!tree.ok || !tree.body?.tree) {
      statuses.push({ label, status: "error", filesScanned: 0 });
      await opts.onRepoComplete?.({ ref, files: [], repoIndex: i + 1, repoTotal: slice.length });
      continue;
    }

    let nodes: GhTreeNode[] = tree.body.tree;
    let truncated = false;
    if (tree.body.truncated) {
      truncated = true;
      emit("tree", i + 1, label, `${label}: large repo, walking subtrees…`);
      const walked = await walkTruncated(ref.owner, ref.repo, branch, fetchImpl, token, onWait, maxFilesPerRepo * 2);
      if (walked.length) nodes = walked;
    }

    const candidates = nodes
      .filter((n) => n.type === "blob" && typeof n.path === "string" && shouldScanPath(n.path!))
      .filter((n) => (n.size ?? 0) <= MAX_FILE_BYTES)
      .slice(0, maxFilesPerRepo);

    const repoBatch: FetchedFile[] = [];
    for (const node of candidates) {
      if (files.length >= maxFilesTotal) {
        warnings.push(`Stopped after ${maxFilesTotal} files.`);
        break;
      }
      const path = node.path!;
      emit("files", i + 1, label, `Fetching ${label} · ${files.length} files · repo ${i + 1}/${slice.length}`);
      try {
        let buf: Uint8Array | null = null;
        if (token && ref.private) {
          const contentUrl = `https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/contents/${path.split("/").map(encodeURIComponent).join("/")}?ref=${encodeURIComponent(branch)}`;
          const cres = await ghFetch(contentUrl, fetchImpl, token, onWait);
          if (cres.ok) {
            const j = (await cres.json()) as { content?: string; encoding?: string; download_url?: string };
            if (j.encoding === "base64" && j.content) {
              const bin = atob(j.content.replace(/\s/g, ""));
              buf = Uint8Array.from(bin, (c) => c.charCodeAt(0));
            } else if (j.download_url) {
              const dres = await ghFetch(j.download_url, fetchImpl, token, onWait);
              if (dres.ok) buf = new Uint8Array(await dres.arrayBuffer());
            }
          }
        } else {
          // raw.githubusercontent.com does NOT count against the API rate limit.
          const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/${encodeURIComponent(branch)}/${path.split("/").map(encodeURIComponent).join("/")}`;
          const res = await fetchImpl(rawUrl);
          if (res.ok) buf = new Uint8Array(await res.arrayBuffer());
        }
        if (!buf || buf.length > MAX_FILE_BYTES) continue;
        const text = bytesToText(buf);
        if (text === null) continue;
        const fetched = { name: `${label}/${path}`, text, branch };
        files.push(fetched);
        repoBatch.push(fetched);
      } catch {
        /* skip unreadable file */
      }
    }

    if (repoBatch.length) {
      reposOk += 1;
      statuses.push({ label, status: "scanned", filesScanned: repoBatch.length, truncated });
    } else {
      statuses.push({ label, status: "empty", filesScanned: 0, truncated });
    }
    await opts.onRepoComplete?.({ ref, files: repoBatch, repoIndex: i + 1, repoTotal: slice.length });
    emit("files", i + 1, label, `Done ${label} · ${reposOk}/${slice.length} repos · ${files.length} files`);
  }

  emit("done", slice.length, "", `Fetched ${files.length} file${files.length === 1 ? "" : "s"} from ${reposOk} repo${reposOk === 1 ? "" : "s"}.`);
  return { files, warnings, reposTried: slice.length, reposOk, statuses, rateLimited, historyNote: HISTORY_NOTE };
}

/** One-line human summary of per-repo outcomes. */
export function statusSummary(statuses: RepoStatus[]): string {
  const total = statuses.length;
  if (!total) return "";
  const n = (s: RepoStatus["status"]) => statuses.filter((x) => x.status === s).length;
  const parts: string[] = [`${n("scanned")} scanned`];
  if (n("empty")) parts.push(`${n("empty")} with no matching files`);
  if (n("private-or-missing")) parts.push(`${n("private-or-missing")} private/not found`);
  if (n("error")) parts.push(`${n("error")} errored`);
  return `${total} repo${total === 1 ? "" : "s"}: ${parts.join(", ")}.`;
}
