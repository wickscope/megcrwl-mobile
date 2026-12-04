/** GitHub PAT storage — browser only. Never committed, never sent except to api.github.com / raw.githubusercontent.com. */

const KEY = "megcrwl.gh_token";
const MODE_KEY = "megcrwl.gh_token_mode"; // "local" | "session"

export type TokenMode = "local" | "session";

function store(mode: TokenMode): Storage | null {
  if (typeof window === "undefined") return null;
  try {
    return mode === "local" ? window.localStorage : window.sessionStorage;
  } catch {
    return null;
  }
}

export function loadToken(): string {
  if (typeof window === "undefined") return "";
  try {
    const mode = (window.localStorage.getItem(MODE_KEY) as TokenMode | null) || "session";
    const primary = store(mode)?.getItem(KEY);
    if (primary) return primary;
    // Fallbacks if mode flipped
    return window.sessionStorage.getItem(KEY) || window.localStorage.getItem(KEY) || "";
  } catch {
    return "";
  }
}

export function saveToken(token: string, mode: TokenMode): void {
  const trimmed = token.trim();
  forgetToken();
  if (!trimmed) return;
  try {
    window.localStorage.setItem(MODE_KEY, mode);
    store(mode)?.setItem(KEY, trimmed);
  } catch {
    /* private mode / quota */
  }
}

export function forgetToken(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(KEY);
    window.sessionStorage.removeItem(KEY);
    window.localStorage.removeItem(MODE_KEY);
  } catch {
    /* ignore */
  }
}

export function tokenMode(): TokenMode {
  if (typeof window === "undefined") return "session";
  try {
    return (window.localStorage.getItem(MODE_KEY) as TokenMode | null) || "session";
  } catch {
    return "session";
  }
}
