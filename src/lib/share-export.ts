/** Mobile-friendly file export: Web Share sheet first (iOS), then download, tab, clipboard. */

export type ExportMode = "share" | "download" | "tab" | "clipboard" | "empty" | "failed";

export type SharePayload = { files: File[] };

export type ExportHooks = {
  filename?: string;
  mime?: string;
  canShare?: (data: SharePayload) => boolean;
  share?: (data: SharePayload) => void | Promise<void>;
  download?: (filename: string, body: string) => boolean;
  openTab?: (body: string) => boolean;
  copy?: (body: string) => void | boolean | Promise<boolean>;
  makeFile?: (body: string, filename: string) => File;
};

export type ExportOutcome = { mode: ExportMode; done?: Promise<boolean> };

/** iOS/iPadOS Safari ignores <a download>, so that path is treated as unavailable there. */
export function downloadAnchorSupported(
  nav: { userAgent?: string; platform?: string; maxTouchPoints?: number } | undefined =
    typeof navigator === "undefined" ? undefined : navigator,
): boolean {
  if (!nav) return typeof document !== "undefined";
  const ua = nav.userAgent ?? "";
  const iOS =
    /iPad|iPhone|iPod/i.test(ua) || (nav.platform === "MacIntel" && (nav.maxTouchPoints ?? 0) > 1);
  return !iOS;
}

/**
 * Export a plain-text file. Must be called directly from a click handler: share is
 * started in the same turn, with no await beforehand, so iOS keeps the gesture.
 *
 * Order: Web Share with a File when canShare supports files, else an
 * <a download> blob link, else a new tab, else the clipboard.
 */
export function exportTextFile(body: string, hooks: ExportHooks = {}): ExportOutcome {
  if (!body) return { mode: "empty" };
  const filename = hooks.filename ?? "addresses.txt";
  const mime = hooks.mime ?? "text/plain";

  const makeFile =
    hooks.makeFile ??
    ((text: string, name: string) => new File([text], name, { type: mime }));

  try {
    const file = makeFile(body, filename);
    const data: SharePayload = { files: [file] };
    const canShare =
      hooks.canShare ??
      ((payload: SharePayload) =>
        typeof navigator !== "undefined" &&
        typeof navigator.canShare === "function" &&
        navigator.canShare(payload));
    if (canShare(data)) {
      const share =
        hooks.share ??
        ((payload: SharePayload) => {
          if (typeof navigator.share !== "function") throw new Error("share unavailable");
          return navigator.share(payload);
        });
      // Start share immediately; do not await, or iOS drops the user gesture.
      const done = Promise.resolve(share(data)).then(
        () => true,
        () => false,
      );
      return { mode: "share", done };
    }
  } catch {
    // Fall through to download / tab / clipboard.
  }

  try {
    const download = hooks.download ?? defaultDownload;
    if (download(filename, body)) return { mode: "download", done: Promise.resolve(true) };
  } catch {
    // Fall through.
  }

  try {
    const openTab = hooks.openTab ?? defaultOpenTab;
    if (openTab(body)) return { mode: "tab", done: Promise.resolve(true) };
  } catch {
    // Fall through.
  }

  try {
    const copy = hooks.copy ?? defaultCopy;
    const result = copy(body);
    const done = Promise.resolve(result === undefined ? true : result).then(
      (ok) => Boolean(ok),
      () => false,
    );
    return { mode: "clipboard", done };
  } catch {
    return { mode: "failed" };
  }
}

function defaultDownload(filename: string, body: string): boolean {
  if (typeof document === "undefined") return false;
  if (!downloadAnchorSupported()) return false;
  const blob = new Blob([body], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.rel = "noopener";
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return true;
}

function defaultOpenTab(body: string): boolean {
  if (typeof window === "undefined" || typeof document === "undefined") return false;
  const blob = new Blob([body], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const opened = window.open(url, "_blank", "noopener");
  if (!opened) {
    URL.revokeObjectURL(url);
    return false;
  }
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  return true;
}

function defaultCopy(body: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    return navigator.clipboard.writeText(body).then(
      () => true,
      () => copyWithExecCommand(body),
    );
  }
  return Promise.resolve(copyWithExecCommand(body));
}

function copyWithExecCommand(body: string): boolean {
  if (typeof document === "undefined") return false;
  const field = document.createElement("textarea");
  field.value = body;
  field.setAttribute("readonly", "");
  field.style.position = "fixed";
  field.style.left = "-9999px";
  document.body.appendChild(field);
  field.select();
  field.setSelectionRange(0, field.value.length);
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  field.remove();
  return ok;
}
