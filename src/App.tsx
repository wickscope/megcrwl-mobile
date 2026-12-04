import { useEffect, useRef, useState } from "react";
import { ClipboardPaste, Download, FileSearch, KeyRound, ShieldAlert, Users } from "lucide-react";
import { attachBalances, isFunded } from "@/lib/balance";
import { EXPORT_FILENAME, findingsTxt } from "@/lib/export";
import { crawlRepos, listAccountRepos, looksLikeRepoBatch, parseRepoLinks, statusSummary, type CrawlProgress } from "@/lib/repos";
import { exportTextFile } from "@/lib/share-export";
import { forgetToken, loadToken, saveToken, tokenMode, type TokenMode } from "@/lib/token";
import { MAX_FILE_BYTES, bytesToText, isFundedFinding, scanTexts, type Finding, type Hit } from "@/lib/scan";

const CHAIN: Record<string, string> = { bitcoin: "BTC", ethereum: "ETH", solana: "SOL" };
const short = (s: string) => (s.length > 28 ? `${s.slice(0, 12)}…${s.slice(-10)}` : s);
const tick = () => new Promise<void>((r) => setTimeout(r, 0));

type ProgressState = {
  percent: number;
  repoIndex: number;
  repoTotal: number;
  repoLabel: string;
  findings: number;
  message: string;
};

function ProgressBar({ progress }: { progress: ProgressState }) {
  const total = Math.max(progress.repoTotal, 0);
  const done = Math.min(progress.repoIndex, total);
  const label =
    total > 0
      ? `${Math.min(done, total)} / ${total} repos`
      : progress.message;
  return (
    <div className="flex flex-col gap-2 border border-border bg-surface p-3" role="status" aria-live="polite">
      <div className="flex items-baseline justify-between gap-3 text-sm">
        <span className="font-medium text-fg">{label}</span>
        <span className="tabular-nums text-primary">{progress.percent}%</span>
      </div>
      <div className="h-2 w-full overflow-hidden bg-bg" aria-hidden>
        <div className="h-full bg-primary transition-[width] duration-300" style={{ width: `${Math.max(0, Math.min(100, progress.percent))}%` }} />
      </div>
      <p className="truncate font-mono text-xs text-muted">{progress.repoLabel ? progress.repoLabel : "…"}</p>
      <p className="text-xs text-muted">
        {progress.findings} finding{progress.findings === 1 ? "" : "s"} so far
        {progress.message ? <span className="text-muted"> · {progress.message}</span> : null}
      </p>
    </div>
  );
}


function balanceText(h: Hit): string {
  const b = h.balance;
  if (!b) return "";
  if (b.status === "ok") return `${b.amount} ${b.unit}`;
  return b.status === "capped" ? "not checked" : "unavailable";
}

function Card({ f }: { f: Finding }) {
  const urgent = isFundedFinding(f);
  const sorted = [...f.addresses].sort((a, b) => Number(isFunded(b.balance)) - Number(isFunded(a.balance)));
  const head = sorted.slice(0, 4);
  const rest = sorted.slice(4);
  return (
    <article className={`border bg-surface ${urgent ? "border-primary" : "border-border"}`}>
      <header className="flex flex-wrap items-baseline justify-between gap-2 px-3 py-3">
        <h2 className="font-display text-lg text-fg">
          {f.label}
          {urgent ? <span className="ml-2 text-sm text-primary">URGENT</span> : null}
        </h2>
        <p className="text-xs text-muted">{f.kind}</p>
      </header>

      <div className="border-t border-border px-3 py-3">
        <p className="text-xs uppercase tracking-wide text-muted">Secret</p>
        <p className="mt-1 break-all font-mono text-sm text-primary select-text">{f.secret}</p>
        {f.passphrases.map((p) => (
          <p key={p} className="mt-1 break-all font-mono text-xs text-fg">
            passphrase: {p}
          </p>
        ))}
      </div>

      <ul className="border-t border-border">
        {f.sources.map((s, idx) => (
          <li key={`${s.file}:${s.line}:${idx}`} className="border-t border-border px-3 py-2 text-sm first:border-t-0">
            <p className="text-fg">
              {s.owner && s.repo ? (
                <>
                  <span className="font-medium">
                    {s.owner}/{s.repo}
                  </span>
                  <span className="text-muted"> · </span>
                  <span className="font-mono text-xs">{s.path || s.file}</span>
                </>
              ) : (
                <span className="font-mono text-xs">{s.file}</span>
              )}
              <span className="text-muted"> · line {s.line}</span>
            </p>
            {s.htmlUrl ? (
              <a href={s.htmlUrl} target="_blank" rel="noopener noreferrer" className="text-xs text-primary underline">
                Open on GitHub
              </a>
            ) : null}
          </li>
        ))}
      </ul>

      {f.addresses.length ? (
        <ul className="border-t border-border">
          {head.map((a) => (
            <li key={`${a.chain}${a.path}${a.address}`} className="flex items-center gap-3 border-t border-border px-3 py-2 text-sm first:border-t-0">
              <span className="w-9 shrink-0 text-xs text-muted">{CHAIN[a.chain]}</span>
              <button
                type="button"
                onClick={() => navigator.clipboard?.writeText(a.address)}
                className="min-w-0 flex-1 truncate text-left font-mono text-fg"
                title="Copy address"
              >
                {short(a.address)}
              </button>
              <span className={`shrink-0 tabular-nums ${isFunded(a.balance) ? "text-primary" : "text-muted"}`}>{balanceText(a)}</span>
            </li>
          ))}
          {rest.length ? (
            <li className="border-t border-border">
              <details>
                <summary className="min-h-11 cursor-pointer list-none px-3 py-3 text-sm text-muted">+{rest.length} more addresses</summary>
                <ul>
                  {rest.map((a) => (
                    <li key={`${a.chain}${a.path}${a.address}`} className="flex items-center gap-3 border-t border-border px-3 py-2 text-sm">
                      <span className="w-9 shrink-0 text-xs text-muted">{CHAIN[a.chain]}</span>
                      <span className="min-w-0 flex-1 truncate font-mono">{short(a.address)}</span>
                      <span className="shrink-0 text-muted">{balanceText(a)}</span>
                    </li>
                  ))}
                </ul>
              </details>
            </li>
          ) : null}
        </ul>
      ) : null}
    </article>
  );
}

export default function App() {
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<ProgressState | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [pasting, setPasting] = useState(false);
  const [pasted, setPasted] = useState("");
  const [account, setAccount] = useState("");
  const [showAccount, setShowAccount] = useState(false);
  const [showToken, setShowToken] = useState(false);
  const [tokenDraft, setTokenDraft] = useState("");
  const [remember, setRemember] = useState(false);
  const [hasToken, setHasToken] = useState(false);
  const [exportLabel, setExportLabel] = useState("Export TXT");

  useEffect(() => {
    const t = loadToken();
    setHasToken(!!t);
    setRemember(tokenMode() === "local");
  }, []);


  function applyCrawlProgress(p: CrawlProgress, findingsCount: number) {
    setProgress({
      percent: p.percent,
      repoIndex: p.phase === "done" ? p.repoTotal : Math.max(0, p.repoIndex),
      repoTotal: p.repoTotal,
      repoLabel: p.repoLabel,
      findings: findingsCount,
      message: p.message,
    });
    setStatus(p.message);
  }

  async function finishScan(files: { name: string; text: string; branch?: string }[], notes: string, extraWarnings: string[] = [], alreadyScanned?: Finding[]) {
    let list = alreadyScanned ?? [];
    if (!alreadyScanned) {
      setStatus("Scanning on this device…");
      setProgress((prev) => prev ? { ...prev, message: "Scanning on this device…" } : { percent: 95, repoIndex: 0, repoTotal: 0, repoLabel: "", findings: 0, message: "Scanning on this device…" });
      await tick();
      const report = scanTexts(files);
      list = report.findings;
      setWarnings([...extraWarnings, ...report.warnings]);
    } else {
      setWarnings((w) => [...extraWarnings, ...w]);
    }
    if (list.length === 0) {
      setFindings([]);
      setProgress(null);
      setStatus(`Nothing found in ${files.length} file${files.length === 1 ? "" : "s"}.${notes}`);
      setBusy(false);
      return;
    }
    setFindings(list);
    setProgress((prev) => prev ? { ...prev, percent: 98, findings: list.length, message: "Checking public balances…" } : null);
    setStatus("Checking public balances (addresses only)…");
    try {
      await attachBalances(list, {
        onProgress: (d, total) => {
          const pct = total ? 98 + Math.round((d / total) * 2) : 99;
          setProgress((prev) => prev ? { ...prev, percent: Math.min(99, pct), findings: list.length, message: `Balances ${d}/${total}` } : null);
          setStatus(`Checking public balances ${d}/${total}`);
          setFindings([...list]);
        },
      });
    } catch {
      /* offline */
    }
    list = [...list].sort((a, b) => Number(isFundedFinding(b)) - Number(isFundedFinding(a)));
    setFindings(list);
    const urgent = list.filter(isFundedFinding).length;
    setProgress(null);
    setStatus(`${list.length} secret${list.length === 1 ? "" : "s"} · ${urgent} urgent (funded/active).${notes}`);
    setBusy(false);
  }

  async function runFromTextFiles(files: { name: string; text: string }[], skipped: string[]) {
    setBusy(true);
    setFindings(null);
    setWarnings([]);
    setProgress(null);
    const notes = skipped.length ? ` ${skipped.length} skipped.` : "";
    const token = loadToken() || undefined;

    if (files.length > 0) {
      const joined = files.map((f) => f.text).join("\n");
      if (looksLikeRepoBatch(joined)) {
        const refs = parseRepoLinks(joined);
        setStatus(`Found ${refs.length} repo${refs.length === 1 ? "" : "s"} in list. Fetching…`);
        setProgress({ percent: 0, repoIndex: 0, repoTotal: refs.length, repoLabel: "", findings: 0, message: "Starting…" });
        await tick();
        const merged = new Map<string, Finding>();
        const crawled = await crawlRepos(refs, {
          token,
          onProgress: (p) => applyCrawlProgress(p, merged.size),
          onRepoComplete: ({ files: repoFiles, repoIndex, repoTotal, ref }) => {
            if (!repoFiles.length) return;
            const report = scanTexts(repoFiles);
            for (const f of report.findings) {
              const existing = merged.get(f.id);
              if (!existing) merged.set(f.id, f);
              else {
                for (const s of f.sources) {
                  if (!existing.sources.some((x) => x.file === s.file && x.line === s.line)) existing.sources.push(s);
                }
              }
            }
            const list = [...merged.values()].sort((a, b) => Number(isFundedFinding(b)) - Number(isFundedFinding(a)));
            setFindings(list);
            setProgress({
              percent: repoTotal ? Math.min(99, Math.round((repoIndex / repoTotal) * 100)) : 0,
              repoIndex,
              repoTotal,
              repoLabel: `${ref.owner}/${ref.repo}`,
              findings: merged.size,
              message: `${merged.size} finding${merged.size === 1 ? "" : "s"} · repo ${repoIndex}/${repoTotal}`,
            });
          },
        });
        const summary = statusSummary(crawled.statuses);
        if (crawled.files.length === 0) {
          setFindings([]);
          setWarnings([summary, ...crawled.warnings].filter(Boolean));
          setProgress(null);
          const why = crawled.rateLimited
            ? " GitHub's hourly limit was hit mid-scan — try again later or add a token."
            : "";
          setStatus(`${summary} No matching files to scan.${why}${notes}`);
          setBusy(false);
          return;
        }
        await finishScan(crawled.files, ` ${summary}${notes}`, [summary, ...crawled.warnings].filter(Boolean), [...merged.values()]);
        return;
      }
    }
    setProgress({ percent: 50, repoIndex: 0, repoTotal: 0, repoLabel: "", findings: 0, message: "Scanning local files…" });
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
    await runFromTextFiles(files, skipped);
    if (input.current) input.current.value = "";
  }

  async function onPaste() {
    const text = pasted;
    setPasted("");
    setPasting(false);
    await runFromTextFiles([{ name: "pasted text", text }], []);
  }

  async function onScanAccount() {
    const login = account.trim().replace(/^@/, "");
    if (!login) return;
    setBusy(true);
    setFindings(null);
    setWarnings([]);
    setProgress({ percent: 0, repoIndex: 0, repoTotal: 0, repoLabel: login, findings: 0, message: `Listing repos for ${login}…` });
    const token = loadToken() || undefined;
    setStatus(`Listing repos for ${login}…`);
    const listed = await listAccountRepos(login, {
      token,
      onProgress: (p) => applyCrawlProgress(p, 0),
    });
    if (!listed.repos.length) {
      setWarnings(listed.warnings);
      setProgress(null);
      setStatus(`No repos found for ${login}.`);
      setBusy(false);
      return;
    }
    setStatus(`Found ${listed.repos.length} repos. Fetching files…`);
    setProgress({ percent: 0, repoIndex: 0, repoTotal: listed.repos.length, repoLabel: "", findings: 0, message: `Found ${listed.repos.length} repos` });
    const merged = new Map<string, Finding>();
    const crawled = await crawlRepos(listed.repos, {
      token,
      onProgress: (p) => applyCrawlProgress(p, merged.size),
      onRepoComplete: ({ files: repoFiles, repoIndex, repoTotal, ref }) => {
        if (!repoFiles.length) return;
        const report = scanTexts(repoFiles);
        for (const f of report.findings) {
          const existing = merged.get(f.id);
          if (!existing) merged.set(f.id, f);
          else {
            for (const s of f.sources) {
              if (!existing.sources.some((x) => x.file === s.file && x.line === s.line)) existing.sources.push(s);
            }
          }
        }
        const list = [...merged.values()].sort((a, b) => Number(isFundedFinding(b)) - Number(isFundedFinding(a)));
        setFindings(list);
        setProgress({
          percent: repoTotal ? Math.min(99, Math.round((repoIndex / repoTotal) * 100)) : 0,
          repoIndex,
          repoTotal,
          repoLabel: `${ref.owner}/${ref.repo}`,
          findings: merged.size,
          message: `${merged.size} finding${merged.size === 1 ? "" : "s"} · repo ${repoIndex}/${repoTotal}`,
        });
      },
    });
    const summary = statusSummary(crawled.statuses);
    if (!crawled.files.length) {
      setWarnings([summary, ...listed.warnings, ...crawled.warnings].filter(Boolean));
      setProgress(null);
      setStatus(`${summary} No matching files to scan.`);
      setBusy(false);
      return;
    }
    await finishScan(crawled.files, ` ${summary}`, [summary, ...listed.warnings, ...crawled.warnings].filter(Boolean), [...merged.values()]);
  }

  function onSaveToken() {
    const mode: TokenMode = remember ? "local" : "session";
    saveToken(tokenDraft, mode);
    setHasToken(!!tokenDraft.trim());
    setTokenDraft("");
    setShowToken(false);
  }

  function onForgetToken() {
    forgetToken();
    setHasToken(false);
    setTokenDraft("");
  }

  function onExport() {
    if (!findings?.length) return;
    setExportLabel("Export TXT");
    const body = findingsTxt(findings);
    const outcome = exportTextFile(body, { filename: EXPORT_FILENAME });
    if (outcome.mode === "clipboard") {
      void outcome.done?.then((ok) => {
        if (ok) {
          setExportLabel("Copied");
          setTimeout(() => setExportLabel("Export TXT"), 2000);
        }
      });
    }
  }

  return (
    <div className="min-h-dvh bg-bg text-fg">
      <main className="mx-auto flex w-full max-w-2xl flex-col gap-4 px-4 pb-16 pt-10">
        <h1 className="font-display text-4xl leading-none tracking-tight text-primary sm:text-6xl">megCRWL</h1>
        <p className="text-sm text-muted">
          Import a <span className="text-fg">.txt</span> with <span className="text-fg">one of your repos per line</span> (<span className="font-mono text-xs">owner/repo</span> or a GitHub URL). megCRWL fetches those repos and shows full secrets so you can patch them. Any account works.
        </p>

        <input
          ref={input}
          type="file"
          multiple
          accept=".txt,.csv,.json,.log,.bak,.backup,.wallet,.seed,.key,.keys,.dat,.md,.env,text/plain,text/csv"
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

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setPasting((v) => !v);
              setShowAccount(false);
              setShowToken(false);
            }}
            className="inline-flex min-h-11 items-center justify-center gap-2 border border-border bg-surface px-3 text-sm text-fg disabled:opacity-60"
          >
            <ClipboardPaste className="size-4" aria-hidden />
            Paste list
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setShowAccount((v) => !v);
              setPasting(false);
              setShowToken(false);
            }}
            className="inline-flex min-h-11 items-center justify-center gap-2 border border-border bg-surface px-3 text-sm text-fg disabled:opacity-60"
          >
            <Users className="size-4" aria-hidden />
            Scan account
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => {
              setShowToken((v) => !v);
              setPasting(false);
              setShowAccount(false);
            }}
            className="inline-flex min-h-11 items-center justify-center gap-2 border border-border bg-surface px-3 text-sm text-fg disabled:opacity-60"
          >
            <KeyRound className="size-4" aria-hidden />
            {hasToken ? "Token on" : "GitHub token"}
          </button>
        </div>

        {pasting ? (
          <div className="flex flex-col gap-3">
            <textarea
              value={pasted}
              onChange={(e) => setPasted(e.target.value)}
              rows={6}
              autoComplete="off"
              autoCorrect="off"
              spellCheck={false}
              placeholder={"owner/repo-one\nowner/repo-two\nhttps://github.com/other-acct/repo-three"}
              className="w-full border border-border bg-surface p-3 font-mono text-sm text-fg"
              aria-label="One repo per line"
            />
            <button type="button" onClick={() => void onPaste()} disabled={!pasted.trim() || busy} className="min-h-11 bg-primary px-3 text-sm font-medium text-bg disabled:opacity-50">
              Scan list
            </button>
          </div>
        ) : null}

        {showAccount ? (
          <div className="flex flex-col gap-3 border border-border bg-surface p-3">
            <label className="text-xs text-muted" htmlFor="acct">
              GitHub username or org (lists all repos; 1200+ supported via pagination)
            </label>
            <input
              id="acct"
              value={account}
              onChange={(e) => setAccount(e.target.value)}
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              placeholder="username"
              className="min-h-11 border border-border bg-bg px-3 font-mono text-sm text-fg"
            />
            <button type="button" disabled={!account.trim() || busy} onClick={() => void onScanAccount()} className="min-h-11 bg-primary px-3 text-sm font-medium text-bg disabled:opacity-50">
              Scan all repos for account
            </button>
          </div>
        ) : null}

        {showToken ? (
          <div className="flex flex-col gap-3 border border-border bg-surface p-3">
            <p className="text-xs text-muted">
              Paste a fine-grained, read-only token (Contents: Read) for private repos and higher rate limits. Stored only on this device — never in the app code.
            </p>
            <input
              type="password"
              value={tokenDraft}
              onChange={(e) => setTokenDraft(e.target.value)}
              autoComplete="off"
              placeholder={hasToken ? "••••••••  (paste to replace)" : "ghp_… or github_pat_…"}
              className="min-h-11 border border-border bg-bg px-3 font-mono text-sm text-fg"
            />
            <label className="flex items-center gap-2 text-sm text-fg">
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
              Remember on this device
            </label>
            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={onSaveToken} disabled={!tokenDraft.trim()} className="min-h-11 bg-primary px-3 text-sm font-medium text-bg disabled:opacity-50">
                Save token
              </button>
              {hasToken ? (
                <button type="button" onClick={onForgetToken} className="min-h-11 border border-border px-3 text-sm text-muted">
                  Forget token
                </button>
              ) : null}
            </div>
          </div>
        ) : null}

        <p className="flex items-start gap-2 text-xs text-muted">
          <ShieldAlert className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden />
          Primary input: a TXT list, one repo per line. Secrets stay in this browser. Only derived public addresses hit public explorers. Export contains live secrets — delete after patching. Default-branch tip only (not full git history).
        </p>

        {progress && busy ? <ProgressBar progress={progress} /> : null}
        <div className="min-h-5 text-sm text-muted" aria-live="polite">
          {status}
        </div>
        {warnings.length ? (
          <details className="text-xs text-muted">
            <summary className="cursor-pointer">{warnings.length} note{warnings.length === 1 ? "" : "s"}</summary>
            <ul className="mt-2 list-disc space-y-1 pl-4">
              {warnings.slice(0, 12).map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          </details>
        ) : null}

        {findings && findings.length > 0 ? (
          <section className="flex flex-col gap-3">
            <div className="flex items-center justify-between gap-3">
              <p className="text-xs text-muted">Export includes full secrets. Delete after use.</p>
              <button type="button" onClick={onExport} className="inline-flex min-h-11 items-center gap-2 border border-border bg-surface px-3 text-sm text-fg">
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
