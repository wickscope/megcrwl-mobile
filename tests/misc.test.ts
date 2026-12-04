import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { attachBalances, formatAmount } from "../src/lib/balance.ts";
import { addressesCsv } from "../src/lib/export.ts";
import { bytesToText, scanTexts } from "../src/lib/scan.ts";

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
  it("csv has addresses only", () => {
    const r = scanTexts([{ name: "a.txt", text: ABANDON }]);
    const csv = addressesCsv(r.findings);
    assert.equal(csv.split("\n")[0], "address,chain,format,balance,transactions");
    assert.equal(csv.includes("abandon"), false);
  });
});
