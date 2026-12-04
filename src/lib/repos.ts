/** Crawl the user's own GitHub repos (any account). Optional on-device PAT for private repos + higher limits. */

import { MAX_FILE_BYTES, bytesToText } from "./scan.ts";

export type RepoRef = { owner: string; repo: string; url: string; private?: boolean; defaultBranch?: string };

export type FetchedFile = { name: string; text: string; branch?: string };

export type CrawlProgress = {
  phase: "list" | "resolve" | "tree" | "files" | "wait" | "done";
  repoIndex: number;
  repoTotal: number;
  repoLabel: string;
  filesFetched: number;
  /** 0–100 when repoTotal > 0 */
  percent: number;
  message: string;
};

export type CrawlResult = {
  files: FetchedFile[];
  warnings: string[];
  reposTried: number;
  reposOk: number;
  historyNote: string;
};

const SCAN_EXTENSIONS = new Set([
  ".txt", ".json", ".csv", ".log", ".bak", ".backup", ".old", ".orig",
  ".wallet", ".keystore", ".seed", ".priv", ".key", ".keys", ".dat",
  ".dump", ".dmp", ".text", ".tsv", ".env", ".pem", ".asc",
]);
const NAME_HINTS = ["backup", "wallet", "seed", "mnemonic", "keystore", "private", "secret", "phrase", "credential"];
const HINT_EXTENSIONS = new Set([
  ...SCAN_EXTENSIONS, ".md", ".html", ".htm", ".conf", ".cfg", ".ini", ".yml", ".yaml", ".xml", ".js", ".ts", ".py", ".sh", "",
]);
const SKIP_DIR_PARTS = new Set([
  ".git", "node_modules", "__pycache__", ".venv", "venv", "dist", ".next", ".cache", "vendor", "target", "build", "out", "coverage",
]);

const REPO_URL_RE =
  /(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)/gi;
const OWNER_REPO_RE = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/;

const DEFAULT_MAX_FILES_PER_REPO = 80;
const DEFAULT_MAX_FILES_TOTAL = 8000;

export const HISTORY_NOTE =
  "Scans the default-branch tip only (not full git history). Secrets removed from HEAD can still exist in older commits — check GitHub secret scanning / git log if a wallet still looks exposed.";

export function parseRepoLinks(text: string): RepoRef[] {
  const seen = new Set<string>();
  const out: RepoRef[] = [];
  const add = (owner: string, repo: string) => {
    const o = owner.trim();
    let r = repo.trim().replace(/\.git$/i, "");
    // Strip trailing path junk if a blob/tree URL was pasted
    r = r.split(/[?#]/)[0];
    if (!o || !r) return;
    const blocked = new Set(["orgs", "settings", "topics", "features", "marketplace", "about", "pricing", "login", "signup"]);
    if (blocked.has(o.toLowerCase())) return;
    if (["settings", "issues", "pulls", "actions", "wiki", "security", "pulse", "projects", "tree", "blob", "commit"].includes(r.toLowerCase())) return;
    const key = `${o.toLowerCase()}/${r.toLowerCase()}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ owner: o, repo: r, url: `https://github.com/${o}/${r}` });
  };
  for (const m of text.matchAll(REPO_URL_RE)) add(m[1], m[2]);
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim().replace(/^[,\s]+|[,\s]+$/g, "");
    if (!line || line.startsWith("#")) continue;
    if (/^(url|link|repo|repository)$/i.test(line)) continue;
    const bare = line.replace(/^["']|["']$/g, "");
    if (/github\.com/i.test(bare)) continue;
    const m = bare.match(OWNER_REPO_RE);
    if (m) add(m[1], m[2]);
  }
  return out;
}

export function looksLikeRepoBatch(text: string): boolean {
  const refs = parseRepoLinks(text);
  if (refs.length === 0) return false;
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  if (!lines.length) return false;
  let linkish = 0;
  for (const line of lines) {
    if (/github\.com/i.test(line) || OWNER_REPO_RE.test(line.replace(/^["']|["']$/g, ""))) linkish += 1;
  }
  return refs.length >= 1 && linkish / lines.length >= 0.5;
}

function shouldScanPath(path: string): boolean {
  const parts = path.split("/");
  if (parts.some((p) => SKIP_DIR_PARTS.has(p) || (p.startsWith(".") && p !== ".env" && p !== ".env.local"))) return false;
  const base = parts[parts.length - 1] ?? "";
  if (!base) return false;
  if (base.startsWith(".") && !base.startsWith(".env")) return false;
  const dot = base.lastIndexOf(".");
  const ext = dot >= 0 ? base.slice(dot).toLowerCase() : "";
  if (SCAN_EXTENSIONS.has(ext)) return true;
  const lower = base.toLowerCase();
  if (NAME_HINTS.some((h) => lower.includes(h)) && HINT_EXTENSIONS.has(ext)) return true;
  return false;
}

type FetchImpl = typeof fetch;

async function sleep(ms: number) {
  await new Promise((r) => setTimeout(r, ms));
}

async function ghFetch(
  url: string,
  fetchImpl: FetchImpl,
  token: string | undefined,
  onWait?: (msg: string) => void,
): Promise<Response> {
  for (let attempt = 0; attempt < 8; attempt++) {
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
    let waitMs = 0;
    if (retryAfter && /^\d+$/.test(retryAfter)) waitMs = Number(retryAfter) * 1000;
    else if (remaining === "0" && reset) {
      waitMs = Math.max(0, Number(reset) * 1000 - Date.now()) + 1500;
    } else {
      waitMs = Math.min(60_000, 2000 * 2 ** attempt);
    }
    // Cap a single wait so the UI can show progress; caller can resume later.
    waitMs = Math.min(waitMs, 90_000);
    if (waitMs < 500) waitMs = 2000;
    const secs = Math.ceil(waitMs / 1000);
    onWait?.(`GitHub rate limit — waiting ${secs}s then resuming…`);
    await sleep(waitMs);
  }
  return fetchImpl(url, {
    headers: {
      Accept: "application/vnd.github+json",
      "User-Agent": "megCRWL-mobile",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
  });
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

function nextLink(link: string | null | undefined): string | null {
  if (!link) return null;
  const m = link.match(/<([^>]+)>;\s*rel="next"/);
  return m ? m[1] : null;
}

/** List public (or all, with token) repos for a user/org. Paginates past 1200+. */
export async function listAccountRepos(
  login: string,
  opts: {
    token?: string;
    fetchImpl?: FetchImpl;
    includeForks?: boolean;
    onProgress?: (p: CrawlProgress) => void;
  } = {},
): Promise<{ repos: RepoRef[]; warnings: string[] }> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const token = opts.token?.trim() || undefined;
  const warnings: string[] = [];
  const repos: RepoRef[] = [];
  const seen = new Set<string>();
  const user = login.trim().replace(/^@/, "");
  if (!user) return { repos, warnings: ["Enter a GitHub username or org."] };

  // Prefer authenticated /user/repos when token present and login matches — includes private.
  // Otherwise /users/{user}/repos (public) or /orgs/{org}/repos.
  let url: string | null = `https://api.github.com/users/${encodeURIComponent(user)}/repos?per_page=100&type=all&sort=updated`;
  if (token) {
    // Probe whether this token's user matches
    const me = await ghJson<{ login?: string }>("https://api.github.com/user", fetchImpl, token, (m) =>
      opts.onProgress?.({ phase: "wait", repoIndex: 0, repoTotal: 0, repoLabel: "", filesFetched: 0, percent: 0, message: m }),
    );
    if (me.ok && me.body?.login && me.body.login.toLowerCase() === user.toLowerCase()) {
      url = "https://api.github.com/user/repos?per_page=100&affiliation=owner,collaborator,organization_member&sort=updated";
    } else {
      // Still try org endpoint if users fails later
      url = `https://api.github.com/users/${encodeURIComponent(user)}/repos?per_page=100&type=all&sort=updated`;
    }
  }

  let page = 0;
  while (url) {
    page += 1;
    opts.onProgress?.({
      phase: "list",
      repoIndex: repos.length,
      repoTotal: Math.max(repos.length, 1),
      repoLabel: user,
      filesFetched: 0,
      percent: 0,
      message: `Listing repos for ${user} (page ${page}, ${repos.length} so far)…`,
    });
    const res = await ghJson<any[]>(url, fetchImpl, token, (m) =>
      opts.onProgress?.({ phase: "wait", repoIndex: repos.length, repoTotal: Math.max(repos.length, 1), repoLabel: user, filesFetched: 0, percent: 0, message: m }),
    );
    if (res.status === 404) {
      // Try org
      if (!url.includes("/orgs/")) {
        url = `https://api.github.com/orgs/${encodeURIComponent(user)}/repos?per_page=100&type=all&sort=updated`;
        continue;
      }
      warnings.push(`Account ${user} not found.`);
      break;
    }
    if (!res.ok || !Array.isArray(res.body)) {
      warnings.push(`Could not list repos for ${user} (HTTP ${res.status}). ${token ? "" : "A token may be required for private repos."}`);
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
      repos.push({
        owner,
        repo,
        url: item.html_url || `https://github.com/${owner}/${repo}`,
        private: !!item.private,
        defaultBranch: item.default_branch,
      });
    }
    url = nextLink(res.link);
  }
  return { repos, warnings };
}

type GhRepo = { default_branch?: string; private?: boolean; message?: string };
type GhTree = { truncated?: boolean; tree?: { path?: string; type?: string; size?: number }[]; message?: string };

export async function crawlRepos(
  refs: RepoRef[],
  opts: {
    token?: string;
    fetchImpl?: FetchImpl;
    maxRepos?: number;
    maxFilesPerRepo?: number;
    maxFilesTotal?: number;
    onProgress?: (p: CrawlProgress) => void;
    /** Called after each repo's files are fetched (for live findings count / early results). */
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
  const slice = refs.slice(0, maxRepos);
  if (refs.length > maxRepos) warnings.push(`Only the first ${maxRepos} repos were crawled.`);

  const onWait = (m: string) => {
    opts.onProgress?.({
      phase: "wait",
      repoIndex: 0,
      repoTotal: slice.length,
      repoLabel: "",
      filesFetched: files.length,
      percent: 0,
      message: m,
    });
  };

  let reposOk = 0;
  const emit = (phase: CrawlProgress["phase"], repoIndex: number, repoLabel: string, message: string) => {
    const repoTotal = slice.length;
    // Count finished repos; while working on one, credit half a step so the bar moves on long runs.
    const units = phase === "done" ? repoTotal : reposOk + (repoIndex > reposOk ? 0.5 : 0);
    const percent = repoTotal <= 0 ? 0 : phase === "done" ? 100 : Math.min(99, Math.round((units / repoTotal) * 100));
    opts.onProgress?.({
      phase,
      repoIndex,
      repoTotal,
      repoLabel,
      filesFetched: files.length,
      percent,
      message,
    });
  };

  for (let i = 0; i < slice.length; i++) {
    const ref = slice[i];
    const label = `${ref.owner}/${ref.repo}`;
    emit("resolve", i + 1, label, `Resolving ${label} (${i + 1}/${slice.length})…`);

    let branch = ref.defaultBranch;
    if (!branch) {
      const meta = await ghJson<GhRepo>(
        `https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}`,
        fetchImpl,
        token,
        onWait,
      );
      if (meta.status === 404) {
        warnings.push(`Skipped ${label}: not found (or private without a token).`);
        continue;
      }
      if (!meta.ok || !meta.body?.default_branch) {
        warnings.push(`Skipped ${label}: could not resolve (HTTP ${meta.status}).`);
        continue;
      }
      branch = meta.body.default_branch;
    }

    emit("tree", i + 1, label, `Listing ${label}…`);

    const tree = await ghJson<GhTree>(
      `https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
      fetchImpl,
      token,
      onWait,
    );
    if (!tree.ok || !tree.body?.tree) {
      warnings.push(`Skipped ${label}: could not list files (HTTP ${tree.status}).`);
      continue;
    }
    if (tree.body.truncated) warnings.push(`${label}: file list was truncated by GitHub.`);

    const candidates = (tree.body.tree || [])
      .filter((n) => n.type === "blob" && typeof n.path === "string" && shouldScanPath(n.path))
      .filter((n) => (n.size ?? 0) <= MAX_FILE_BYTES)
      .slice(0, maxFilesPerRepo);

    let gotAny = false;
    const repoBatch: FetchedFile[] = [];
    for (const node of candidates) {
      if (files.length >= maxFilesTotal) {
        warnings.push(`Stopped after ${maxFilesTotal} files.`);
        emit("done", slice.length, label, `Stopped after ${maxFilesTotal} files.`);
        return { files, warnings, reposTried: slice.length, reposOk, historyNote: HISTORY_NOTE };
      }
      const path = node.path!;
      emit("files", i + 1, label, `Fetching ${label} · ${files.length} files · repo ${i + 1}/${slice.length}`);
      try {
        // Prefer Contents API when token present (private raw URLs need auth); else raw.githubusercontent.com
        let buf: Uint8Array | null = null;
        if (token) {
          const contentUrl = `https://api.github.com/repos/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/contents/${path
            .split("/")
            .map(encodeURIComponent)
            .join("/")}?ref=${encodeURIComponent(branch)}`;
          const cres = await ghFetch(contentUrl, fetchImpl, token, onWait);
          if (cres.ok) {
            const j = (await cres.json()) as { content?: string; encoding?: string; download_url?: string };
            if (j.encoding === "base64" && j.content) {
              const bin = atob(j.content.replace(/\n/g, ""));
              buf = Uint8Array.from(bin, (c) => c.charCodeAt(0));
            } else if (j.download_url) {
              const dres = await ghFetch(j.download_url, fetchImpl, token, onWait);
              if (dres.ok) buf = new Uint8Array(await dres.arrayBuffer());
            }
          }
        } else {
          const rawUrl = `https://raw.githubusercontent.com/${encodeURIComponent(ref.owner)}/${encodeURIComponent(ref.repo)}/${encodeURIComponent(branch)}/${path
            .split("/")
            .map(encodeURIComponent)
            .join("/")}`;
          const res = await fetchImpl(rawUrl);
          if (res.ok) buf = new Uint8Array(await res.arrayBuffer());
        }
        if (!buf || buf.length > MAX_FILE_BYTES) continue;
        const text = bytesToText(buf);
        if (text === null) continue;
        const fetched = { name: `${label}/${path}`, text, branch };
        files.push(fetched);
        repoBatch.push(fetched);
        gotAny = true;
      } catch {
        /* skip */
      }
    }
    if (gotAny) reposOk += 1;
    else warnings.push(`${label}: no scannable files on default branch.`);
    await opts.onRepoComplete?.({ ref, files: repoBatch, repoIndex: i + 1, repoTotal: slice.length });
    emit("files", i + 1, label, `Done ${label} · ${reposOk}/${slice.length} repos · ${files.length} files`);
  }

  emit("done", slice.length, "", `Fetched ${files.length} file${files.length === 1 ? "" : "s"} from ${reposOk} repo${reposOk === 1 ? "" : "s"}.`);

  return { files, warnings, reposTried: slice.length, reposOk, historyNote: HISTORY_NOTE };
}
