import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { attachBalances, formatAmount } from "../src/lib/balance.ts";
import { addressesCsv, addressesTxt } from "../src/lib/export.ts";
import { crawlRepos, looksLikeRepoBatch, parseRepoLinks } from "../src/lib/repos.ts";
import { bytesToText, scanTexts } from "../src/lib/scan.ts";
import { exportTextFile } from "../src/lib/share-export.ts";

const ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("scan", () => {
  it("derives the published BIP39/BIP84/BIP86/ETH/SOL vectors", () => {
    const [f] = scanTexts([{ name: "a.txt", text: `seed: ${ABANDON}` }]).findings;
    const by = new Map(f.addresses.map((a) => [a.path, a.address]));
    assert.equal(by.get("m/44'/0'/0'/0/0"), "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA");
    assert.equal(by.get("m/84'/0'/0'/0/0"), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    assert.equal(by.get("m/86'/0'/0'/0/0"), "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");
    assert.equal(by.get("m/44'/60'/0'/0/0"), "0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
    assert.equal(by.get("m/44'/501'/0'/0'"), "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk");
  });
  it("lists the same wallet once even when it appears in two files", () => {
    const r = scanTexts([
      { name: "a.txt", text: ABANDON },
      { name: "b.txt", text: `backup ${ABANDON}` },
    ]);
    assert.equal(r.findings.length, 1);
    assert.equal(r.findings[0].sources.length, 2);
  });
  it("never puts a secret in a finding", () => {
    const r = scanTexts([{ name: "a.txt", text: `${ABANDON}\nKwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn` }]);
    const dump = JSON.stringify(r.findings);
    assert.equal(dump.includes("abandon"), false);
    assert.equal(dump.includes("KwDiBf89"), false);
  });
  it("extracts printable runs from binary files", () => {
    const bytes = new Uint8Array([0, 1, 2, ...new TextEncoder().encode(`wallet seed ${ABANDON}`), 0, 3]);
    assert.match(bytesToText(bytes) ?? "", /abandon/);
  });
  it("a bare list of github links finds no wallet secrets locally", () => {
    const batch = "https://github.com/example-owner/alpha\nhttps://github.com/other-acct/beta\n";
    const r = scanTexts([{ name: "links.txt", text: batch }]);
    assert.equal(r.findings.length, 0);
    assert.equal(looksLikeRepoBatch(batch), true);
  });
});

describe("repo links", () => {
  it("parses full URLs and owner/repo lines from any account", () => {
    const text = `
# mine
https://github.com/alice/wallet-bak
bob/other-backup
https://github.com/carol/stuff.git
https://github.com/alice/wallet-bak
`;
    const refs = parseRepoLinks(text);
    assert.deepEqual(
      refs.map((r) => `${r.owner}/${r.repo}`),
      ["alice/wallet-bak", "carol/stuff", "bob/other-backup"],
    );
  });

  it("detects a repo-link batch vs a seed backup", () => {
    assert.equal(looksLikeRepoBatch("https://github.com/a/b\nhttps://github.com/c/d\n"), true);
    assert.equal(looksLikeRepoBatch(`seed: ${ABANDON}`), false);
  });

  it("crawls public repo trees via mocked GitHub API and finds the seed", async () => {
    const fakeFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("api.github.com/repos/synth-owner/synth-repo") && !url.includes("/git/trees")) {
        return new Response(JSON.stringify({ default_branch: "main", private: false }), { status: 200 });
      }
      if (url.includes("/git/trees/main")) {
        return new Response(
          JSON.stringify({
            truncated: false,
            tree: [
              { path: "notes.txt", type: "blob", size: 80 },
              { path: "node_modules/x.js", type: "blob", size: 10 },
              { path: "readme.md", type: "blob", size: 20 },
            ],
          }),
          { status: 200 },
        );
      }
      if (url.includes("raw.githubusercontent.com/synth-owner/synth-repo/main/notes.txt")) {
        return new Response(`backup seed: ${ABANDON}\n`, { status: 200 });
      }
      if (url.includes("raw.githubusercontent.com")) {
        return new Response("nope", { status: 200 });
      }
      return new Response("missing", { status: 404 });
    }) as unknown as typeof fetch;

    const crawled = await crawlRepos([{ owner: "synth-owner", repo: "synth-repo", url: "https://github.com/synth-owner/synth-repo" }], {
      fetchImpl: fakeFetch,
    });
    assert.equal(crawled.files.length, 1);
    assert.equal(crawled.files[0].name, "synth-owner/synth-repo/notes.txt");
    const r = scanTexts(crawled.files);
    assert.equal(r.findings.length, 1);
    assert.ok(r.findings[0].addresses.some((a) => a.address.startsWith("bc1q")));
    assert.equal(JSON.stringify(r.findings).includes("abandon"), false);
  });
});

describe("balances", () => {
  it("formats amounts exactly", () => {
    assert.equal(formatAmount(150000000n, 8), "1.5");
    assert.equal(formatAmount(1n, 8), "0.00000001");
    assert.equal(formatAmount(0n, 18), "0");
  });
  it("sends only public addresses to explorers", async () => {
    const [f] = scanTexts([{ name: "a.txt", text: ABANDON }]).findings;
    const sent: string[] = [];
    const fake = (async (url: string, init?: RequestInit) => {
      sent.push(url + (init?.body ?? ""));
      return new Response(JSON.stringify([{ id: 1, result: "0x0" }, { id: 2, result: "0x0" }]), { status: 200 });
    }) as unknown as typeof fetch;
    await attachBalances([f], { fetchImpl: fake, limit: 4 });
    assert.ok(sent.length >= 4);
    assert.equal(sent.join("\n").includes("abandon"), false);
  });
  it("txt has addresses only, one per line", () => {
    const r = scanTexts([{ name: "a.txt", text: ABANDON }]);
    const txt = addressesTxt(r.findings);
    assert.equal(txt.includes("abandon"), false);
    assert.equal(txt.includes(","), false);
    assert.match(txt, /^[^\n]+\n/);
    assert.ok(txt.split("\n").filter(Boolean).length >= 3);
  });
  it("csv still has addresses only", () => {
    const r = scanTexts([{ name: "a.txt", text: ABANDON }]);
    const csv = addressesCsv(r.findings);
    assert.equal(csv.split("\n")[0], "address,chain,format,balance,transactions");
    assert.equal(csv.includes("abandon"), false);
  });
});

describe("export", () => {
  it("prefers the share sheet when available", () => {
    const calls: string[] = [];
    const outcome = exportTextFile("addr1\n", {
      canShare: () => {
        calls.push("canShare");
        return true;
      },
      share: () => {
        calls.push("share");
      },
      download: () => {
        calls.push("download");
        return true;
      },
    });
    assert.equal(outcome.mode, "share");
    assert.deepEqual(calls, ["canShare", "share"]);
  });
});
