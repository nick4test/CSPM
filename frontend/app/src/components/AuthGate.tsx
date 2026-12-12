import React, { useState } from "react";
import { Lock, UserPlus, LogIn, Loader2 } from "lucide-react";
import { storeTokens, type AuthTokens } from "../lib/api";
import { BrandMark } from "./BrandMark";

interface Props {
  initialError?: string;
  onAuthenticated: () => void;
}

export const AuthGate: React.FC<Props> = ({ initialError = "", onAuthenticated }) => {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(initialError);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    const u = username.trim();
    if (!u || !password) {
      setError("Username and password are required");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const res = await fetch(`/api/auth/${mode}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: u, password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || data.detail || `HTTP ${res.status}`);
      }
      storeTokens(data as AuthTokens);
      setPassword("");
      onAuthenticated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[var(--bg-page)]/90 p-6">
      <div className="w-full max-w-md rounded-2xl border border-[var(--border-strong)] bg-[var(--bg-card)] p-6 ui-popover-shadow animate-ui-enter">
        <div className="flex items-center gap-3 mb-6">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-raised)] text-[var(--text-primary)]">
            <BrandMark size={20} />
          </div>
          <div>
            <h1 className="text-lg font-medium tracking-tight text-[var(--text-primary)]">
              CDE Attack Path
            </h1>
            <p className="text-xs text-[var(--text-muted)]">
              AWS security posture workspace
            </p>
          </div>
        </div>

        <div className="mb-5 grid grid-cols-2 gap-1 rounded-xl bg-[var(--bg-deep)] p-1 border border-[var(--border-hairline)]">
          <button
            type="button"
            onClick={() => { setMode("login"); setError(""); }}
            className={`flex h-8 items-center justify-center gap-2 rounded-lg text-xs font-medium ui-transition cursor-pointer ${
              mode === "login"
                ? "bg-[var(--bg-raised)] text-[var(--text-primary)] ui-active-highlight"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            <LogIn className="h-4 w-4" strokeWidth={1.5} /> Sign in
          </button>
          <button
            type="button"
            onClick={() => { setMode("register"); setError(""); }}
            className={`flex h-8 items-center justify-center gap-2 rounded-lg text-xs font-medium ui-transition cursor-pointer ${
              mode === "register"
                ? "bg-[var(--bg-raised)] text-[var(--text-primary)] ui-active-highlight"
                : "text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
            }`}
          >
            <UserPlus className="h-4 w-4" strokeWidth={1.5} /> Create account
          </button>
        </div>

        <form onSubmit={submit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5">
              Username
            </label>
            <input
              type="text"
              autoFocus
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="secops-lead"
              className="w-full h-10 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 text-sm text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none focus:ring-2 focus:ring-[var(--accent-tint)] ui-transition"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5">
              Password
            </label>
            <div className="relative">
              <input
                type="password"
                autoComplete={mode === "register" ? "new-password" : "current-password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 8 characters"
                className="w-full h-10 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] pl-3 pr-9 text-sm text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none focus:ring-2 focus:ring-[var(--accent-tint)] ui-transition"
              />
              <Lock className="pointer-events-none absolute right-3 top-3 h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} />
            </div>
          </div>

          {(error || initialError) && (
            <div className="rounded-lg border border-[var(--negative)]/30 bg-[var(--negative)]/10 px-3 py-2 text-xs text-[var(--negative)]">
              {error || initialError}
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="flex h-10 w-full items-center justify-center gap-2 rounded-lg bg-[var(--btn-primary-bg)] px-4 text-sm font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] disabled:opacity-50 ui-transition cursor-pointer"
          >
            {busy && <Loader2 className="h-4 w-4 animate-spin" strokeWidth={1.5} />}
            {mode === "register" ? "Create account" : "Sign in"}
          </button>
        </form>
      </div>
    </div>
  );
};
