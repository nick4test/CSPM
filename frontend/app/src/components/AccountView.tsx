import React from "react";
import { KeyRound, LogOut, FolderKanban } from "lucide-react";
import type { ProjectInfo, UserInfo, ViewName } from "../types";

interface Props {
  user: UserInfo | null;
  projects: ProjectInfo[];
  activeProjectId: string;
  onNavigate: (v: ViewName) => void;
  onLogout: () => void;
}

export const AccountView: React.FC<Props> = ({
  user,
  projects,
  activeProjectId,
  onNavigate,
  onLogout,
}) => {
  const active = projects.find((p) => p.id === activeProjectId);
  return (
    <div className="flex-1 overflow-y-auto px-6 py-8">
      <div className="mx-auto max-w-2xl space-y-6 animate-ui-enter">
        <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-6 ui-card-shadow space-y-5">
          <div className="flex items-center gap-3.5">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-raised)] text-base font-medium text-[var(--text-primary)] uppercase">
              {(user?.username || "U")[0]}
            </div>
            <div>
              <h1 className="text-lg font-medium text-[var(--text-primary)]">
                {user?.username || "Offline session"}
              </h1>
              <p className="text-xs text-[var(--text-muted)]">
                {user ? `Role: ${user.role}` : "Not authenticated to backend API"}
              </p>
            </div>
          </div>

          <div className="divide-y divide-[var(--border-hairline)] rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] text-xs">
            {user && (
              <>
                <div className="flex justify-between px-4 py-3">
                  <span className="text-[var(--text-muted)]">User ID</span>
                  <span className="font-mono text-[var(--text-primary)] tabular-nums">{user.id}</span>
                </div>
                <div className="flex justify-between px-4 py-3">
                  <span className="text-[var(--text-muted)]">Created</span>
                  <span className="font-mono text-[var(--text-primary)] tabular-nums">
                    {user.created_at?.replace("T", " ").slice(0, 19) || "—"}
                  </span>
                </div>
                <div className="flex justify-between px-4 py-3">
                  <span className="text-[var(--text-muted)]">Last login</span>
                  <span className="font-mono text-[var(--text-primary)] tabular-nums">
                    {user.last_login?.replace("T", " ").slice(0, 19) || "—"}
                  </span>
                </div>
              </>
            )}
            <div className="flex justify-between px-4 py-3">
              <span className="text-[var(--text-muted)]">Saved projects</span>
              <span className="font-mono text-[var(--text-primary)] tabular-nums">{projects.length}</span>
            </div>
            <div className="flex justify-between px-4 py-3">
              <span className="text-[var(--text-muted)]">Active project</span>
              <span className="font-mono text-[var(--text-primary)] tabular-nums">
                {active ? `${active.name} (${active.findings || 0} findings)` : "None"}
              </span>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => onNavigate("projects")}
              className="inline-flex h-9 items-center gap-2 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-raised)] px-3.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)] ui-transition cursor-pointer"
            >
              <FolderKanban className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> Manage projects
            </button>
            <button
              type="button"
              onClick={() => onNavigate("settings")}
              className="inline-flex h-9 items-center gap-2 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-raised)] px-3.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)] ui-transition cursor-pointer"
            >
              <KeyRound className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> MCP API keys
            </button>
            {user && (
              <button
                type="button"
                onClick={onLogout}
                className="ml-auto inline-flex h-9 items-center gap-2 rounded-lg border border-[var(--negative)]/30 bg-[var(--negative)]/10 px-3.5 text-xs font-medium text-[var(--negative)] hover:bg-[var(--negative)]/20 ui-transition cursor-pointer"
              >
                <LogOut className="h-4 w-4" strokeWidth={1.5} /> Sign out
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
