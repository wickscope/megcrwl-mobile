import { useRef, useState } from "react";
import { ClipboardPaste, Download, FileSearch, ShieldCheck } from "lucide-react";
import { attachBalances, isFunded } from "@/lib/balance";
import { addressesCsv } from "@/lib/export";
import { MAX_FILE_BYTES, bytesToText, scanTexts, type Finding, type Hit } from "@/lib/scan";

const CHAIN: Record<string, string> = { bitcoin: "BTC", ethereum: "ETH", solana: "SOL" };

function download(filename: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv;charset=utf-8" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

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

  async function run(files: { name: string; text: string }[], skipped: string[]) {
    setBusy(true);
    setFindings(null);
    setStatus("Scanning on this device…");
    await tick();
    const report = scanTexts(files);
    const list = report.findings;
    setFindings(list);
    const notes = skipped.length ? ` ${skipped.length} file${skipped.length === 1 ? "" : "s"} skipped.` : "";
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
    setFindings([...list].sort((a, b) => Number(b.addresses.some((x) => isFunded(x.balance))) - Number(a.addresses.some((x) => isFunded(x.balance)))));
    const funded = list.filter((f) => f.addresses.some((a) => isFunded(a.balance))).length;
    setStatus(`${list.length} found · ${funded} with activity.${notes}`);
    setBusy(false);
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
    await run(files, skipped);
    if (input.current) input.current.value = "";
  }

  async function onPaste() {
    const text = pasted;
    setPasted("");
    setPasting(false);
    await run([{ name: "pasted text", text }], []);
  }

  return (
    <div className="min-h-dvh bg-bg text-fg">
      <main className="mx-auto flex w-full max-w-2xl flex-col gap-5 px-4 pb-16 pt-10">
        <h1 className="font-display text-4xl leading-none tracking-tight text-primary sm:text-6xl">megCRWL</h1>

        <input ref={input} type="file" multiple className="hidden" onChange={(e) => void onFiles(e.target.files)} />
        <button
          type="button"
          disabled={busy}
          onClick={() => input.current?.click()}
          className="inline-flex min-h-16 w-full items-center justify-center gap-3 bg-primary px-6 font-display text-2xl tracking-wide text-bg disabled:opacity-60"
        >
          <FileSearch className="size-7" aria-hidden />
          {busy ? "Scanning…" : "Scan backup files"}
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
              className="w-full border border-border bg-surface p-3 font-mono text-sm text-fg"
              aria-label="Text to scan"
            />
            <button type="button" onClick={() => void onPaste()} disabled={!pasted.trim()} className="min-h-11 bg-primary px-3 text-sm font-medium text-bg disabled:opacity-50">
              Scan text
            </button>
          </div>
        ) : null}

        <p className="flex items-start gap-2 text-xs text-muted">
          <ShieldCheck className="mt-0.5 size-4 shrink-0" aria-hidden />
          Files never leave your device and keys are never shown. Only derived public addresses are checked against public explorers.
        </p>

        <div className="min-h-5 text-sm text-muted" aria-live="polite">
          {status}
        </div>

        {findings && findings.length > 0 ? (
          <section className="flex flex-col gap-3">
            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => download("addresses.csv", addressesCsv(findings))}
                className="inline-flex min-h-11 items-center gap-2 border border-border bg-surface px-3 text-sm text-fg"
              >
                <Download className="size-4" aria-hidden />
                Export CSV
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
