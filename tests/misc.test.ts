import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { attachBalances, formatAmount } from "../src/lib/balance.ts";
import { findingsTxt } from "../src/lib/export.ts";
import { crawlRepos, looksLikeRepoBatch, parseRepoLinks } from "../src/lib/repos.ts";
import { bytesToText, scanTexts } from "../src/lib/scan.ts";
import { exportTextFile } from "../src/lib/share-export.ts";

const ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const WIF = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

describe("scan", () => {
  it("derives the published BIP39 vectors and keeps the full secret", () => {
    const [f] = scanTexts([{ name: "owner/repo/notes.txt", text: `seed: ${ABANDON}`, branch: "main" }]).findings;
    assert.equal(f.secret, ABANDON);
    assert.equal(f.sources[0].owner, "owner");
    assert.equal(f.sources[0].repo, "repo");
    assert.equal(f.sources[0].path, "notes.txt");
    assert.match(f.sources[0].htmlUrl || "", /github\.com\/owner\/repo\/blob\/main\/notes\.txt#L/);
    const by = new Map(f.addresses.map((a) => [a.path, a.address]));
    assert.equal(by.get("m/84'/0'/0'/0/0"), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
  });

  it("dedupes identical secrets but lists every location", () => {
    const r = scanTexts([
      { name: "a/b/one.txt", text: ABANDON, branch: "main" },
      { name: "c/d/two.txt", text: `backup ${ABANDON}`, branch: "main" },
    ]);
    assert.equal(r.findings.length, 1);
    assert.equal(r.findings[0].sources.length, 2);
    assert.equal(r.findings[0].secret, ABANDON);
  });

  it("keeps full WIF secret for patching", () => {
    const r = scanTexts([{ name: "x/y/key.log", text: WIF, branch: "main" }]);
    assert.ok(r.findings.some((f) => f.secret === WIF));
  });

  it("extracts printable runs from binary files", () => {
    const bytes = new Uint8Array([0, 1, 2, ...new TextEncoder().encode(`wallet seed ${ABANDON}`), 0, 3]);
    assert.match(bytesToText(bytes) ?? "", /abandon/);
  });

  it("a bare list of github links finds no wallet secrets until crawled", () => {
    const batch = "https://github.com/example-owner/alpha\nhttps://github.com/other-acct/beta\n";
    assert.equal(scanTexts([{ name: "links.txt", text: batch }]).findings.length, 0);
    assert.equal(looksLikeRepoBatch(batch), true);
  });

  it("imports a TXT with one owner/repo per line as a repo batch", () => {
    const batch = "synth-owner/alpha\nother-acct/beta\nthird/gamma\n";
    assert.equal(looksLikeRepoBatch(batch), true);
    assert.deepEqual(
      parseRepoLinks(batch).map((r) => `${r.owner}/${r.repo}`),
      ["synth-owner/alpha", "other-acct/beta", "third/gamma"],
    );
  });
});

describe("repo links", () => {
  it("parses full URLs and owner/repo lines from any account", () => {
    const text = `
https://github.com/alice/wallet-bak
bob/other-backup
https://github.com/carol/stuff.git
`;
    const refs = parseRepoLinks(text);
    assert.deepEqual(
      refs.map((r) => `${r.owner}/${r.repo}`),
      ["alice/wallet-bak", "carol/stuff", "bob/other-backup"],
    );
  });

  it("crawls via mocked API and surfaces the full secret + path", async () => {
    const fakeFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("api.github.com/repos/synth-owner/synth-repo") && !url.includes("/git/trees") && !url.includes("/contents/")) {
        return new Response(JSON.stringify({ default_branch: "main", private: false }), { status: 200 });
      }
      if (url.includes("/git/trees/main")) {
        return new Response(
          JSON.stringify({ truncated: false, tree: [{ path: "wallet/seed.txt", type: "blob", size: 80 }] }),
          { status: 200 },
        );
      }
      if (url.includes("raw.githubusercontent.com/synth-owner/synth-repo/main/wallet/seed.txt")) {
        return new Response(`mnemonic: ${ABANDON}\n`, { status: 200 });
      }
      return new Response("missing", { status: 404 });
    }) as unknown as typeof fetch;

    const crawled = await crawlRepos([{ owner: "synth-owner", repo: "synth-repo", url: "https://github.com/synth-owner/synth-repo" }], {
      fetchImpl: fakeFetch,
    });
    assert.equal(crawled.files.length, 1);
    const r = scanTexts(crawled.files);
    assert.equal(r.findings[0].secret, ABANDON);
    assert.equal(r.findings[0].sources[0].path, "wallet/seed.txt");
    assert.match(crawled.historyNote, /history/i);
  });
});

describe("balances + export", () => {
  it("formats amounts exactly", () => {
    assert.equal(formatAmount(150000000n, 8), "1.5");
  });

  it("balance requests never include the secret", async () => {
    const [f] = scanTexts([{ name: "a/b/c.txt", text: ABANDON, branch: "main" }]).findings;
    const sent: string[] = [];
    const fake = (async (url: string, init?: RequestInit) => {
      sent.push(url + (init?.body ?? ""));
      return new Response(JSON.stringify([{ id: 1, result: "0x0" }, { id: 2, result: "0x0" }]), { status: 200 });
    }) as unknown as typeof fetch;
    await attachBalances([f], { fetchImpl: fake, limit: 4 });
    assert.equal(sent.join("\n").includes("abandon"), false);
  });

  it("TXT export includes full secret, repo, path, line, and warning", () => {
    const r = scanTexts([{ name: "alice/bak/notes.txt", text: `seed ${ABANDON}`, branch: "main" }]);
    const txt = findingsTxt(r.findings);
    assert.match(txt, /CONTAINS LIVE SECRETS/);
    assert.match(txt, new RegExp(`secret: ${ABANDON}`));
    assert.match(txt, /alice\/bak/);
    assert.match(txt, /path: notes\.txt/);
    assert.match(txt, /line: /);
    assert.match(txt, /address: /);
  });

  it("prefers the share sheet when available", () => {
    const calls: string[] = [];
    const outcome = exportTextFile("secret: x\n", {
      canShare: () => {
        calls.push("canShare");
        return true;
      },
      share: () => {
        calls.push("share");
      },
    });
    assert.equal(outcome.mode, "share");
    assert.deepEqual(calls, ["canShare", "share"]);
  });
});
