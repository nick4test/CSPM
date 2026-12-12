import React, { useEffect, useState } from "react";
import { KeyRound, Copy, Check, Plus, ShieldOff, Terminal } from "lucide-react";
import type { ApiKeyItem } from "../types";
import { apiFetch } from "../lib/api";

type McpClient = "opencode" | "claude" | "antigravity";

const MCP_ENDPOINT = "http://127.0.0.1:8765/mcp";

export const SettingsView: React.FC = () => {
  const [keys, setKeys] = useState<ApiKeyItem[]>([]);
  const [name, setName] = useState("");
  const [expiresIn, setExpiresIn] = useState(0);
  const [newKey, setNewKey] = useState("");
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedConfig, setCopiedConfig] = useState(false);
  const [copiedCli, setCopiedCli] = useState(false);
  const [clientTab, setClientTab] = useState<McpClient>("opencode");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await apiFetch<{ keys: ApiKeyItem[] }>("/keys");
      setKeys(res.keys || []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load API keys");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const createKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      const res = await apiFetch<{ key: string }>("/keys", {
        json: { name: name.trim(), expires_in: expiresIn },
      });
      setNewKey(res.key);
      setName("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create key");
    }
  };

  const revokeKey = async (id: string) => {
    if (!confirm("Revoke this API key? MCP clients using it will stop working immediately.")) return;
    await apiFetch(`/keys/${id}`, { method: "DELETE" });
    await load();
  };

  const copyWithState = (txt: string, setter: (v: boolean) => void) => {
    navigator.clipboard?.writeText(txt);
    setter(true);
    setTimeout(() => setter(false), 1800);
  };

  const token = newKey || "csk_your_api_key_here";

  const clientConfigs: Record<
    McpClient,
    { label: string; path: string; json: string; cli?: string }
  > = {
    opencode: {
      label: "OpenCode",
      path: "opencode.json",
      json: JSON.stringify(
        {
          mcp: {
            cspm: {
              type: "remote",
              url: MCP_ENDPOINT,
              enabled: true,
              headers: {
                Authorization: `Bearer ${token}`,
              },
            },
          },
        },
        null,
        2
      ),
    },
    claude: {
      label: "Claude Code",
      path: ".mcp.json",
      json: JSON.stringify(
        {
          mcpServers: {
            cspm: {
              type: "http",
              url: MCP_ENDPOINT,
              headers: {
                Authorization: `Bearer ${token}`,
              },
            },
          },
        },
        null,
        2
      ),
      cli: `claude mcp add --transport http cspm ${MCP_ENDPOINT} --header "Authorization: Bearer ${token}"`,
    },
    antigravity: {
      label: "Antigravity",
      path: "~/.gemini/config/mcp_config.json",
      json: JSON.stringify(
        {
          mcpServers: {
            cspm: {
              url: MCP_ENDPOINT,
              headers: {
                Authorization: `Bearer ${token}`,
              },
            },
          },
        },
        null,
        2
      ),
    },
  };

  const activeConfig = clientConfigs[clientTab];

  return (
    <div className="flex-1 overflow-y-auto px-6 py-8">
      <div className="mx-auto max-w-3xl space-y-6 animate-ui-enter">
        <div>
          <h1 className="text-[28px] leading-[1.15] font-medium tracking-[-0.02em] text-[var(--text-primary)]">
            MCP and API keys
          </h1>
          <p className="mt-1.5 text-[13px] text-[var(--text-secondary)]">
            Create long-lived <code className="font-mono text-[var(--accent)]">csk_</code> credentials for the MCP server. Every request resolves to your account and active project.
          </p>
        </div>

        <section className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-6 ui-card-shadow">
          <div className="flex items-center gap-2 text-sm font-medium text-[var(--text-primary)] mb-4">
            <KeyRound className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> Issue API key
          </div>

          <form onSubmit={createKey} className="flex flex-wrap gap-2">
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Key label (e.g. opencode-mcp)"
              maxLength={64}
              className="flex-1 h-9 min-w-[180px] rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none ui-transition"
            />
            <select
              value={expiresIn}
              onChange={(e) => setExpiresIn(Number(e.target.value))}
              className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 text-xs text-[var(--text-primary)] focus:border-[var(--accent)] focus:outline-none"
            >
              <option value={0}>Never expires</option>
              <option value={2592000}>30 days</option>
              <option value={7776000}>90 days</option>
              <option value={31536000}>1 year</option>
            </select>
            <button
              type="submit"
              className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[var(--btn-primary-bg)] px-4 text-xs font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] ui-transition cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" strokeWidth={1.5} /> Create key
            </button>
          </form>

          {error && (
            <div className="mt-3 rounded-lg border border-[var(--negative)]/30 bg-[var(--negative)]/10 px-3 py-2 text-xs text-[var(--negative)]">
              {error}
            </div>
          )}

          {newKey && (
            <div className="mt-4 rounded-lg border border-[var(--positive)]/35 bg-[var(--positive)]/10 p-4">
              <div className="flex items-center justify-between gap-3">
                <code className="break-all font-mono text-xs font-medium text-[var(--positive)]">
                  {newKey}
                </code>
                <button
                  type="button"
                  onClick={() => copyWithState(newKey, setCopiedKey)}
                  className="inline-flex h-7 items-center gap-1.5 rounded-md bg-[var(--positive)] px-2.5 text-xs font-medium text-[#141415] shrink-0 cursor-pointer"
                >
                  {copiedKey ? <Check className="h-3.5 w-3.5" strokeWidth={1.5} /> : <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />}
                  {copiedKey ? "Copied" : "Copy"}
                </button>
              </div>
              <p className="mt-1.5 text-xs text-[var(--text-secondary)]">
                Save this key now — it is shown once.
              </p>
            </div>
          )}

          <div className="mt-5 space-y-2">
            {loading ? (
              <div className="text-xs text-[var(--text-muted)]">Loading keys</div>
            ) : keys.length === 0 ? (
              <div className="rounded-lg border border-dashed border-[var(--border-strong)] p-4 text-center text-xs text-[var(--text-muted)]">
                No API keys created
              </div>
            ) : (
              keys.map((k) => (
                <div
                  key={k.id}
                  className="flex items-center justify-between gap-3 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-[var(--text-primary)] flex items-center gap-2">
                      <span>{k.name || "unnamed"}</span>
                      {k.revoked && (
                        <span className="rounded bg-[var(--negative)]/15 px-1.5 py-0.5 text-[11px] font-medium text-[var(--negative)]">
                          Revoked
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 text-[11px] text-[var(--text-muted)] tabular-nums">
                      Created {k.created_at?.slice(0, 10)}
                      {" · "}
                      {k.expires_at
                        ? `Expires ${new Date(k.expires_at * 1000).toISOString().slice(0, 10)}`
                        : "Never expires"}
                      {k.last_used_at ? ` · Last used ${k.last_used_at.slice(0, 16).replace("T", " ")}` : ""}
                    </div>
                  </div>
                  {!k.revoked && (
                    <button
                      type="button"
                      onClick={() => revokeKey(k.id)}
                      className="inline-flex h-7 items-center gap-1.5 rounded-md border border-[var(--border-hairline)] px-2.5 text-[11px] font-medium text-[var(--negative)] hover:border-[var(--negative)]/40 hover:bg-[var(--negative)]/10 ui-transition cursor-pointer"
                    >
                      <ShieldOff className="h-3.5 w-3.5" strokeWidth={1.5} /> Revoke
                    </button>
                  )}
                </div>
              ))
            )}
          </div>
        </section>

        {/* MCP Client Configurations */}
        <section className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-6 ui-card-shadow space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-sm font-medium text-[var(--text-primary)]">
              <Terminal className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} />
              <span>MCP client configuration</span>
            </div>

            <div className="inline-flex rounded-lg bg-[var(--bg-deep)] p-1 border border-[var(--border-hairline)]">
              {(["opencode", "claude", "antigravity"] as McpClient[]).map((cid) => {
                const active = clientTab === cid;
                return (
                  <button
                    key={cid}
                    type="button"
                    onClick={() => {
                      setClientTab(cid);
                      setCopiedConfig(false);
                      setCopiedCli(false);
                    }}
                    className={`h-7 rounded-md px-3 text-xs font-medium ui-transition cursor-pointer ${
                      active
                        ? "bg-[var(--bg-raised)] text-[var(--text-primary)] ui-active-highlight"
                        : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {clientConfigs[cid].label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center justify-between text-xs text-[var(--text-muted)]">
            <span>
              Config file: <code className="font-mono text-[var(--text-primary)]">{activeConfig.path}</code>
            </span>
            <button
              type="button"
              onClick={() => copyWithState(activeConfig.json, setCopiedConfig)}
              className="inline-flex h-7 items-center gap-1.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-2.5 text-[11px] font-medium text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
            >
              {copiedConfig ? <Check className="h-3.5 w-3.5 text-[var(--positive)]" strokeWidth={1.5} /> : <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />}
              {copiedConfig ? "Copied" : "Copy JSON"}
            </button>
          </div>

          <pre className="overflow-x-auto rounded-lg bg-[var(--bg-deep)] p-4 font-mono text-xs text-[var(--text-secondary)] border border-[var(--border-hairline)]">
            {activeConfig.json}
          </pre>

          {activeConfig.cli && (
            <div className="space-y-2 pt-1">
              <div className="flex items-center justify-between text-xs text-[var(--text-muted)]">
                <span>CLI command</span>
                <button
                  type="button"
                  onClick={() => copyWithState(activeConfig.cli!, setCopiedCli)}
                  className="inline-flex h-7 items-center gap-1.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-2.5 text-[11px] font-medium text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
                >
                  {copiedCli ? <Check className="h-3.5 w-3.5 text-[var(--positive)]" strokeWidth={1.5} /> : <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />}
                  {copiedCli ? "Copied" : "Copy command"}
                </button>
              </div>
              <pre className="overflow-x-auto rounded-lg bg-[var(--bg-deep)] p-3 font-mono text-xs text-[var(--text-secondary)] border border-[var(--border-hairline)]">
                {activeConfig.cli}
              </pre>
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
