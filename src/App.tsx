import { useRef, useState } from "react";
import { ClipboardPaste, Download, FileSearch, ShieldCheck } from "lucide-react";
import { attachBalances, isFunded } from "@/lib/balance";
import { EXPORT_FILENAME, addressesTxt } from "@/lib/export";
import { crawlRepos, looksLikeRepoBatch, parseRepoLinks } from "@/lib/repos";
import { exportTextFile } from "@/lib/share-export";
import { MAX_FILE_BYTES, bytesToText, scanTexts, type Finding, type Hit } from "@/lib/scan";

const CHAIN: Record<string, string> = { bitcoin: "BTC", ethereum: "ETH", solana: "SOL" };

const short = (s: string) => (s.length > 22 ? `${s.slice(0, 10)}…${s.slice(-8)}` : s);
const tick = () => new Promise<void>((r) => setTimeout(r, 0));

function balanceText(h: Hit): string {
  const b = h.balance;
  if (!b) return "";
  if (b.status === "ok") return `${b.amount} ${b.unit}`;
  return b.status === "capped" ? "not checked" : "unavailable";
}

function AddressRow({ hit }: { hit: Hit }) {
  const funded = isFunded(hit.balance);
  return (
    <li className="flex items-center gap-3 border-t border-border px-3 py-2 text-sm first:border-t-0">
      <span className="w-9 shrink-0 text-xs text-muted">{CHAIN[hit.chain]}</span>
      <button
        type="button"
        onClick={() => navigator.clipboard?.writeText(hit.address)}
        className="min-w-0 flex-1 truncate text-left font-mono text-fg"
        title="Copy address"
        aria-label={`Copy ${hit.address}`}
      >
        {short(hit.address)}
      </button>
      <span className={`shrink-0 tabular-nums ${funded ? "text-primary" : "text-muted"}`}>{balanceText(hit)}</span>
    </li>
  );
}

function Card({ f }: { f: Finding }) {
  const funded = f.addresses.some((a) => isFunded(a.balance));
  const sorted = [...f.addresses].sort((a, b) => Number(isFunded(b.balance)) - Number(isFunded(a.balance)));
  const head = sorted.slice(0, 3);
  const rest = sorted.slice(3);
  const file = f.sources[0]?.file ?? "";
  return (
    <article className={`border bg-surface ${funded ? "border-primary" : "border-border"}`}>
      <header className="flex items-baseline justify-between gap-3 px-3 py-3">
        <h2 className="font-display text-lg text-fg">{f.label}</h2>
        <p className="min-w-0 truncate text-xs text-muted">
          {file}
          {f.sources.length > 1 ? ` +${f.sources.length - 1}` : ""}
        </p>
      </header>
      {f.addresses.length === 0 ? (
        <p className="border-t border-border px-3 py-2 text-sm text-muted">Same addresses as listed above</p>
      ) : (
        <ul>
          {head.map((a) => (
            <AddressRow key={`${a.chain}${a.path}${a.address}`} hit={a} />
          ))}
          {rest.length > 0 ? (
            <li className="border-t border-border">
              <details>
                <summary className="min-h-11 cursor-pointer list-none px-3 py-3 text-sm text-muted">+{rest.length} more</summary>
                <ul>
                  {rest.map((a) => (
                    <AddressRow key={`${a.chain}${a.path}${a.address}`} hit={a} />
                  ))}
                </ul>
              </details>
            </li>
          ) : null}
        </ul>
      )}
    </article>
  );
}

export default function App() {
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<string | null>(null);
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [pasting, setPasting] = useState(false);
  const [pasted, setPasted] = useState("");
  const [exportLabel, setExportLabel] = useState("Export TXT");

  async function finishScan(files: { name: string; text: string }[], notes: string) {
    setStatus("Scanning on this device…");
    await tick();
    const report = scanTexts(files);
    const list = report.findings;
    setFindings(list);
    if (list.length === 0) {
      setStatus(`Nothing found in ${files.length} file${files.length === 1 ? "" : "s"}.${notes}`);
      setBusy(false);
      return;
    }
    setStatus("Checking public balances…");
    try {
      await attachBalances(list, {
        onProgress: (d, t) => {
          setStatus(`Checking public balances ${d}/${t}`);
          setFindings([...list]);
        },
      });
    } catch {
      /* offline: addresses still show */
    }
    setFindings(
      [...list].sort(
        (a, b) =>
          Number(b.addresses.some((x) => isFunded(x.balance))) -
          Number(a.addresses.some((x) => isFunded(x.balance))),
      ),
    );
    const funded = list.filter((f) => f.addresses.some((a) => isFunded(a.balance))).length;
    setStatus(`${list.length} found · ${funded} with activity.${notes}`);
    setBusy(false);
  }

  async function runLocal(files: { name: string; text: string }[], skipped: string[]) {
    setBusy(true);
    setFindings(null);
    const notes = skipped.length ? ` ${skipped.length} file${skipped.length === 1 ? "" : "s"} skipped.` : "";

    // If the upload is a list of GitHub repo links (any owner), crawl those repos then scan.
    if (files.length > 0) {
      const joined = files.map((f) => f.text).join("\n");
      if (looksLikeRepoBatch(joined)) {
        const refs = parseRepoLinks(joined);
        setStatus(`Found ${refs.length} repo link${refs.length === 1 ? "" : "s"}. Fetching public files…`);
        await tick();
        const crawled = await crawlRepos(refs, {
          onProgress: (p) => setStatus(p.message),
        });
        const warn = crawled.warnings.length ? ` ${crawled.warnings.slice(0, 3).join(" ")}` : "";
        if (crawled.files.length === 0) {
          setFindings([]);
          setStatus(`No scannable files fetched from ${refs.length} repo${refs.length === 1 ? "" : "s"}.${warn}${notes}`);
          setBusy(false);
          return;
        }
        await finishScan(crawled.files, `${warn}${notes}`);
        return;
      }
    }

    await finishScan(files, notes);
  }

  async function onFiles(fl: FileList | null) {
    if (!fl || fl.length === 0) return;
    const files: { name: string; text: string }[] = [];
    const skipped: string[] = [];
    for (const file of Array.from(fl)) {
      if (file.size > MAX_FILE_BYTES) {
        skipped.push(file.name);
        continue;
      }
      const text = bytesToText(new Uint8Array(await file.arrayBuffer()));
      if (text === null) skipped.push(file.name);
      else files.push({ name: file.name, text });
    }
    await runLocal(files, skipped);
    if (input.current) input.current.value = "";
  }

  async function onPaste() {
    const text = pasted;
    setPasted("");
    setPasting(false);
    await runLocal([{ name: "pasted text", text }], []);
  }

  function onExport() {
    if (!findings || findings.length === 0) return;
    setExportLabel("Export TXT");
    const body = addressesTxt(findings);
    const outcome = exportTextFile(body, { filename: EXPORT_FILENAME });
    if (outcome.mode === "clipboard") {
      void outcome.done?.then((ok) => {
        if (ok) {
          setExportLabel("Copied");
          setTimeout(() => setExportLabel("Export TXT"), 2000);
        }
      });
    } else if (outcome.mode === "share") {
      void outcome.done?.then((ok) => {
        if (!ok) {
          // User cancelled share — try clipboard as soft fallback without requiring another tap if possible.
          setExportLabel("Export TXT");
        }
      });
    } else if (outcome.mode === "empty" || outcome.mode === "failed") {
      setExportLabel("Export failed");
      setTimeout(() => setExportLabel("Export TXT"), 2000);
    }
  }

  return (
    <div className="min-h-dvh bg-bg text-fg">
      <main className="mx-auto flex w-full max-w-2xl flex-col gap-5 px-4 pb-16 pt-10">
        <h1 className="font-display text-4xl leading-none tracking-tight text-primary sm:text-6xl">megCRWL</h1>

        <input
          ref={input}
          type="file"
          multiple
          accept=".txt,.csv,.json,.log,.bak,.backup,.wallet,.seed,.key,.keys,.dat,.md,text/plain,text/csv"
          className="hidden"
          onChange={(e) => void onFiles(e.target.files)}
        />
        <button
          type="button"
          disabled={busy}
          onClick={() => input.current?.click()}
          className="inline-flex min-h-16 w-full items-center justify-center gap-3 bg-primary px-6 font-display text-2xl tracking-wide text-bg disabled:opacity-60"
        >
          <FileSearch className="size-7" aria-hidden />
          {busy ? "Scanning…" : "Scan"}
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => setPasting((v) => !v)}
          className="inline-flex min-h-11 items-center justify-center gap-2 border border-border bg-surface px-3 text-sm text-fg disabled:opacity-60"
        >
          <ClipboardPaste className="size-4" aria-hidden />
          Paste text instead
        </button>
        {pasting ? (
          <div className="flex flex-col gap-3">
            <textarea
              value={pasted}
              onChange={(e) => setPasted(e.target.value)}
              rows={6}
              autoComplete="off"
              autoCorrect="off"
              spellCheck={false}
              placeholder={"Wallet backup text, or GitHub repo links\nhttps://github.com/any-owner/any-repo"}
              className="w-full border border-border bg-surface p-3 font-mono text-sm text-fg"
              aria-label="Text to scan"
            />
            <button
              type="button"
              onClick={() => void onPaste()}
              disabled={!pasted.trim()}
              className="min-h-11 bg-primary px-3 text-sm font-medium text-bg disabled:opacity-50"
            >
              Scan text
            </button>
          </div>
        ) : null}

        <p className="flex items-start gap-2 text-xs text-muted">
          <ShieldCheck className="mt-0.5 size-4 shrink-0" aria-hidden />
          Upload backup files, or a list of GitHub repo links from any account. Public repo files are fetched and scanned on this device; keys are never shown. Export is addresses only.
        </p>

        <div className="min-h-5 text-sm text-muted" aria-live="polite">
          {status}
        </div>

        {findings && findings.length > 0 ? (
          <section className="flex flex-col gap-3">
            <div className="flex justify-end">
              <button
                type="button"
                onClick={onExport}
                className="inline-flex min-h-11 items-center gap-2 border border-border bg-surface px-3 text-sm text-fg"
              >
                <Download className="size-4" aria-hidden />
                {exportLabel}
              </button>
            </div>
            {findings.map((f) => (
              <Card key={f.id} f={f} />
            ))}
          </section>
        ) : null}
      </main>
    </div>
  );
}
