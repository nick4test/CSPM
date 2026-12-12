export interface AuthTokens {
  access_token: string;
  refresh_token: string;
  user?: {
    id: string;
    username: string;
    role: string;
    created_at?: string;
    last_login?: string;
  };
}

const ACCESS_KEY = "cspm.access";
const REFRESH_KEY = "cspm.refresh";

export function getStoredTokens() {
  return {
    access: localStorage.getItem(ACCESS_KEY) || "",
    refresh: localStorage.getItem(REFRESH_KEY) || "",
  };
}

export function storeTokens(t: AuthTokens) {
  localStorage.setItem(ACCESS_KEY, t.access_token || "");
  localStorage.setItem(REFRESH_KEY, t.refresh_token || "");
}

export function clearTokens() {
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
}

export function jwtClaims(token: string) {
  try {
    const part = token.split(".")[1];
    if (!part) return null;
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    return JSON.parse(decodeURIComponent(escape(atob(padded))));
  } catch {
    return null;
  }
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

let refreshPromise: Promise<AuthTokens> | null = null;
let onSessionDead: ((msg: string) => void) | null = null;

export function setSessionDeadHandler(fn: (msg: string) => void) {
  onSessionDead = fn;
}

export async function refreshSession(): Promise<AuthTokens> {
  if (refreshPromise) return refreshPromise;
  const { refresh } = getStoredTokens();
  if (!refresh) {
    onSessionDead?.("Sign in to load your projects.");
    throw new ApiError("Session expired", 401);
  }
  refreshPromise = fetch("/api/auth/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refresh }),
  })
    .then(async (res) => {
      if (!res.ok) return null;
      return (await res.json()) as AuthTokens;
    })
    .then((tok) => {
      if (!tok || !tok.access_token) {
        clearTokens();
        onSessionDead?.("Session expired — please sign in again.");
        throw new ApiError("Session expired", 401);
      }
      storeTokens(tok);
      return tok;
    })
    .finally(() => {
      refreshPromise = null;
    });
  return refreshPromise;
}

export async function apiFetch<T = unknown>(
  path: string,
  options: {
    method?: string;
    json?: unknown;
    raw?: File | Blob | string;
    filename?: string;
    projectName?: string;
    params?: Record<string, string | number | boolean | undefined | null>;
  } = {},
  depth = 0
): Promise<T> {
  const qs = new URLSearchParams();
  if (options.params) {
    for (const [k, v] of Object.entries(options.params)) {
      if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
    }
  }
  const url = `/api${path}${qs.toString() ? `?${qs.toString()}` : ""}`;
  const { access } = getStoredTokens();

  const headers: Record<string, string> = { Accept: "application/json" };
  if (access) headers.Authorization = `Bearer ${access}`;

  let body: BodyInit | undefined;
  if (options.raw !== undefined) {
    headers["Content-Type"] = "application/json";
    if (options.filename) headers["X-Filename"] = options.filename;
    if (options.projectName) headers["X-Project-Name"] = options.projectName;
    body = options.raw;
  } else if (options.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.json);
  }

  const res = await fetch(url, {
    method: options.method || (options.json !== undefined || options.raw !== undefined ? "POST" : "GET"),
    headers,
    body,
  });

  if (res.status === 401 && depth === 0) {
    await refreshSession();
    return apiFetch<T>(path, options, 1);
  }
  if (res.status === 401) {
    clearTokens();
    onSessionDead?.("Session expired — please sign in again.");
    throw new ApiError("Session expired", 401);
  }
  if (!res.ok) {
    const errJson = await res.json().catch(() => null);
    const msg = errJson?.error || errJson?.detail || `HTTP ${res.status}`;
    throw new ApiError(msg, res.status);
  }
  return (await res.json()) as T;
}
