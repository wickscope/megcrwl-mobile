import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { crawlRepos, looksLikeRepoBatch, parseRepoLinks, statusSummary } from "../src/lib/repos.ts";
import { scanTexts } from "../src/lib/scan.ts";

const ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const WIF = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

describe("input parsing (silent-zero causes)", () => {
  it("handles CRLF + UTF-8 BOM one-repo-per-line (Windows TXT)", () => {
    const txt = "\uFEFFowner-one/repo-a\r\nowner-two/repo-b\r\nowner-three/repo-c\r\n";
    assert.equal(looksLikeRepoBatch(txt), true);
    assert.deepEqual(parseRepoLinks(txt).map((r) => `${r.owner}/${r.repo}`), ["owner-one/repo-a", "owner-two/repo-b", "owner-three/repo-c"]);
  });

  it("handles trailing slash, .git, https/http, www, and trailing whitespace", () => {
    const txt = [
      "owner/repo-slash/",
      "owner/repo-git.git",
      "http://github.com/owner/repo-http   ",
      "https://www.github.com/owner/repo-www/",
      "https://github.com/owner/repo-tree/tree/main",
      "https://github.com/owner/repo-blob/blob/main/path/to/file.json",
    ].join("\n");
    const names = parseRepoLinks(txt).map((r) => `${r.owner}/${r.repo}`);
    assert.ok(names.includes("owner/repo-slash"));
    assert.ok(names.includes("owner/repo-git"));
    assert.ok(names.includes("owner/repo-http"));
    assert.ok(names.includes("owner/repo-www"));
    assert.ok(names.includes("owner/repo-tree"));
    assert.ok(names.includes("owner/repo-blob"));
  });

  it("ignores comments, csv headers, and quotes", () => {
    const txt = `# my repos\n"owner/a"\nrepo\nurl\nowner/b , trailing`;
    const names = parseRepoLinks(txt).map((r) => `${r.owner}/${r.repo}`);
    assert.deepEqual(names, ["owner/a", "owner/b"]);
  });
});

describe("crawl resilience", () => {
  const ok = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

  it("uses HEAD and only one API call per public repo (no metadata call)", async () => {
    const apiCalls: string[] = [];
    const fake = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("https://api.github.com")) apiCalls.push(url);
      if (url.includes("/git/trees/HEAD")) return ok({ truncated: false, tree: [{ path: "seed.txt", type: "blob", size: 70 }] });
      if (url.includes("raw.githubusercontent.com") && url.endsWith("/HEAD/seed.txt")) return new Response(`seed ${ABANDON}`, { status: 200 });
      return new Response("x", { status: 404 });
    }) as unknown as typeof fetch;

    const r = await crawlRepos([{ owner: "o", repo: "r", url: "" }], { fetchImpl: fake });
    assert.equal(apiCalls.length, 1, "exactly one API call (the tree) per public repo");
    assert.match(apiCalls[0], /\/git\/trees\/HEAD/);
    assert.equal(r.files.length, 1);
    assert.equal(scanTexts(r.files).findings[0].secret, ABANDON);
  });

  it("follows a truncated tree by walking subtrees", async () => {
    const fake = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/git/trees/HEAD?recursive=1")) return ok({ truncated: true, tree: [] });
      if (url.includes("/git/trees/HEAD") && !url.includes("recursive")) {
        return ok({ truncated: false, tree: [
          { path: "dir", type: "tree", sha: "sub1" },
          { path: "root.txt", type: "blob", size: 40 },
        ]});
      }
      if (url.includes("/git/trees/sub1")) return ok({ truncated: false, tree: [{ path: "wallet.txt", type: "blob", size: 70 }] });
      if (url.includes("raw.githubusercontent.com") && url.includes("wallet.txt")) return new Response(`backup ${ABANDON}`, { status: 200 });
      if (url.includes("raw.githubusercontent.com") && url.includes("root.txt")) return new Response(WIF, { status: 200 });
      return new Response("x", { status: 404 });
    }) as unknown as typeof fetch;

    const r = await crawlRepos([{ owner: "o", repo: "big", url: "" }], { fetchImpl: fake });
    const secrets = scanTexts(r.files).findings.map((f) => f.secret);
    assert.ok(secrets.includes(ABANDON), "found seed inside a subtree");
    assert.ok(r.statuses[0].truncated);
  });

  it("skips a private/404 repo quietly and keeps going", async () => {
    const fake = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/repos/o/private/git/trees")) return new Response("{}", { status: 404 });
      if (url.includes("/repos/o/public/git/trees/HEAD")) return ok({ truncated: false, tree: [{ path: "k.txt", type: "blob", size: 60 }] });
      if (url.includes("raw.githubusercontent.com/o/public/HEAD/k.txt")) return new Response(WIF, { status: 200 });
      return new Response("x", { status: 404 });
    }) as unknown as typeof fetch;

    const r = await crawlRepos([
      { owner: "o", repo: "private", url: "" },
      { owner: "o", repo: "public", url: "" },
    ], { fetchImpl: fake });
    assert.equal(r.statuses.find((s) => s.label === "o/private")?.status, "private-or-missing");
    assert.equal(r.statuses.find((s) => s.label === "o/public")?.status, "scanned");
    assert.match(statusSummary(r.statuses), /2 repos: 1 scanned.*1 private\/not found/);
  });

  it("auto-waits on a 403 rate limit then resumes", async () => {
    let first = true;
    const fake = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/git/trees/HEAD")) {
        if (first) {
          first = false;
          return new Response("{}", { status: 403, headers: { "X-RateLimit-Remaining": "0", "Retry-After": "0" } });
        }
        return ok({ truncated: false, tree: [{ path: "s.txt", type: "blob", size: 70 }] });
      }
      if (url.includes("raw.githubusercontent.com")) return new Response(`seed ${ABANDON}`, { status: 200 });
      return new Response("x", { status: 404 });
    }) as unknown as typeof fetch;
    let waited = false;
    const r = await crawlRepos([{ owner: "o", repo: "r", url: "" }], {
      fetchImpl: fake,
      onProgress: (p) => { if (p.phase === "wait") waited = true; },
    });
    assert.equal(waited, true, "showed a waiting state");
    assert.equal(r.rateLimited, true);
    assert.equal(r.files.length, 1);
  });
});
