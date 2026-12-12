import React, { useState, useRef, useEffect } from "react";
import {
  LayoutDashboard,
  Network,
  Table2,
  FolderKanban,
  KeyRound,
  User,
  LogOut,
  Plus,
  ChevronDown,
  Sun,
  Moon,
  Check,
  HardDrive,
  Cloud,
  Radar,
} from "lucide-react";
import type {
  LocalProject,
  ProjectInfo,
  ReportTotals,
  UserInfo,
  ViewName,
} from "../types";
import { BrandMark } from "./BrandMark";

interface Props {
  view: ViewName;
  onViewChange: (v: ViewName) => void;
  projects: ProjectInfo[];
  localProjects: LocalProject[];
  activeProjectId: string;
  activeLocalId: string;
  apiMode: boolean;
  totals: ReportTotals | null;
  user: UserInfo | null;
  dark: boolean;
  onToggleTheme: () => void;
  onSelectServerProject: (id: string) => void;
  onSelectLocalProject: (id: string) => void;
  onOpenUpload: () => void;
  onLogout: () => void;
  activeScanCount?: number;
}

export const TopBar: React.FC<Props> = ({
  view,
  onViewChange,
  projects,
  localProjects,
  activeProjectId,
  activeLocalId,
  apiMode,
  totals,
  user,
  dark,
  onToggleTheme,
  onSelectServerProject,
  onSelectLocalProject,
  onOpenUpload,
  onLogout,
  activeScanCount = 0,
}) => {
  const [projOpen, setProjOpen] = useState(false);
  const [userOpen, setUserOpen] = useState(false);
  const projRef = useRef<HTMLDivElement>(null);
  const userRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const close = (e: MouseEvent) => {
      if (projRef.current && !projRef.current.contains(e.target as Node)) setProjOpen(false);
      if (userRef.current && !userRef.current.contains(e.target as Node)) setUserOpen(false);
    };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, []);

  const activeServer = projects.find((p) => p.id === activeProjectId);
  const activeLocal = localProjects.find((p) => p.id === activeLocalId);
  const activeLabel = apiMode
    ? activeServer?.name || activeServer?.id || "Select project"
    : activeLocal?.name || "Local preview";

  const navItems: { id: ViewName; label: string; icon: React.ReactNode }[] = [
    { id: "overview", label: "Overview", icon: <LayoutDashboard className="h-4 w-4" strokeWidth={1.5} /> },
    { id: "graph", label: "Attack Graph", icon: <Network className="h-4 w-4" strokeWidth={1.5} /> },
    { id: "findings", label: "Findings", icon: <Table2 className="h-4 w-4" strokeWidth={1.5} /> },
    { id: "projects", label: "Projects", icon: <FolderKanban className="h-4 w-4" strokeWidth={1.5} /> },
    { id: "scan", label: "AWS Scan", icon: <Radar className="h-4 w-4" strokeWidth={1.5} /> },
  ];

  return (
    <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-[var(--border-hairline)] bg-[var(--bg-deep)] px-6">
      {/* Left: Brand + Project Switcher */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={() => onViewChange("overview")}
          className="flex items-center gap-2.5 text-left text-[var(--text-primary)] hover:opacity-85 ui-transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] rounded-md cursor-pointer"
        >
          <span className="flex h-7 w-7 items-center justify-center rounded-md border border-[var(--border-hairline)] bg-[var(--bg-card)] text-[var(--text-primary)]">
            <BrandMark size={16} />
          </span>
          <span className="hidden sm:inline text-[15px] font-medium tracking-tight">
            CDE Attack Path
          </span>
        </button>

        <span className="hidden sm:inline text-[var(--border-strong)] select-none">/</span>

        {/* Project Switcher Dropdown */}
        <div className="relative" ref={projRef}>
          <button
            type="button"
            onClick={() => setProjOpen((v) => !v)}
            className="flex h-8 items-center gap-2 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] px-2.5 text-[13px] font-medium text-[var(--text-primary)] hover:border-[var(--border-strong)] ui-transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] cursor-pointer max-w-[220px]"
          >
            {apiMode ? (
              <Cloud className="h-4 w-4 shrink-0 text-[var(--text-muted)]" strokeWidth={1.5} />
            ) : (
              <HardDrive className="h-4 w-4 shrink-0 text-[var(--text-muted)]" strokeWidth={1.5} />
            )}
            <span className="truncate">{activeLabel}</span>
            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" strokeWidth={1.5} />
          </button>

          {projOpen && (
            <div className="absolute left-0 mt-2 w-80 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-card)] p-2 ui-popover-shadow z-50 animate-ui-enter">
              <div className="flex items-center justify-between px-2 py-1.5">
                <span className="text-xs font-medium text-[var(--text-muted)]">
                  Projects
                </span>
                <button
                  type="button"
                  onClick={() => { setProjOpen(false); onOpenUpload(); }}
                  className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-[var(--accent)] hover:bg-[var(--accent-tint)] ui-transition cursor-pointer"
                >
                  <Plus className="h-3.5 w-3.5" strokeWidth={1.5} /> Add JSON
                </button>
              </div>

              <div className="max-h-72 overflow-y-auto space-y-1 mt-1">
                {projects.map((p) => {
                  const selected = apiMode && p.id === activeProjectId;
                  return (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => { setProjOpen(false); onSelectServerProject(p.id); }}
                      className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-xs ui-transition cursor-pointer ${
                        selected
                          ? "bg-[var(--bg-raised)] text-[var(--text-primary)] ui-active-highlight"
                          : "hover:bg-[var(--bg-hover)] text-[var(--text-secondary)]"
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-[var(--text-primary)] truncate">{p.name || p.id}</div>
                        <div className="text-xs text-[var(--text-muted)] truncate tabular-nums">
                          {p.profile || p.filename || "report.json"} · {p.findings || 0} findings
                        </div>
                      </div>
                      {selected && <Check className="h-4 w-4 shrink-0 text-[var(--accent)]" strokeWidth={1.5} />}
                    </button>
                  );
                })}

                {localProjects.map((lp) => {
                  const selected = !apiMode && lp.id === activeLocalId;
                  return (
                    <button
                      key={lp.id}
                      type="button"
                      onClick={() => { setProjOpen(false); onSelectLocalProject(lp.id); }}
                      className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-xs ui-transition cursor-pointer ${
                        selected
                          ? "bg-[var(--bg-raised)] text-[var(--text-primary)] ui-active-highlight"
                          : "hover:bg-[var(--bg-hover)] text-[var(--text-secondary)]"
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-[var(--text-primary)] truncate">Local: {lp.name}</div>
                        <div className="text-xs text-[var(--text-muted)] truncate tabular-nums">
                          {lp.findings} findings · browser only
                        </div>
                      </div>
                      {selected && <Check className="h-4 w-4 shrink-0 text-[var(--accent)]" strokeWidth={1.5} />}
                    </button>
                  );
                })}

                {!projects.length && !localProjects.length && (
                  <div className="px-3 py-4 text-center text-xs text-[var(--text-muted)]">
                    No projects uploaded
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Center: Primary Navigation */}
      <nav className="flex items-center gap-1" aria-label="Primary">
        {navItems.map((item) => {
          const active = view === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onViewChange(item.id)}
              className={`flex h-8 items-center gap-2 rounded-lg px-3 text-[13px] font-medium ui-transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] cursor-pointer ${
                active
                  ? "bg-[var(--bg-raised)] text-[var(--text-primary)] border border-[var(--border-hairline)] ui-active-highlight"
                  : "text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)]/60 border border-transparent"
              }`}
            >
              <span className={active ? "text-[var(--text-primary)]" : "text-[var(--text-muted)]"}>
                {item.icon}
              </span>
              <span className="hidden md:inline">{item.label}</span>
              {item.id === "scan" && activeScanCount > 0 && (
                <span className="ml-0.5 rounded bg-[var(--positive)]/15 px-1.5 py-0.5 font-mono text-[11px] font-medium text-[var(--positive)] tabular-nums">
                  {activeScanCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Right: Severity Summary + Actions + Theme + User */}
      <div className="flex items-center gap-2">
        {totals && (
          <div className="hidden xl:flex items-center gap-2.5 pr-2 text-xs font-mono text-[var(--text-muted)] tabular-nums">
            <span className="flex items-center gap-1.5" title="Critical">
              <span className="h-1.5 w-1.5 rounded-full bg-[var(--sev-critical)]" />
              <span className="text-[var(--text-primary)]">{totals.CRITICAL}</span>
            </span>
            <span className="flex items-center gap-1.5" title="High">
              <span className="h-1.5 w-1.5 rounded-full bg-[var(--sev-high)]" />
              <span className="text-[var(--text-secondary)]">{totals.HIGH}</span>
            </span>
            <span className="text-[var(--border-strong)]">·</span>
            <span title="Total findings">{totals.total.toLocaleString()} total</span>
          </div>
        )}

        <button
          type="button"
          onClick={onOpenUpload}
          className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] px-3 text-[13px] font-medium text-[var(--text-primary)] hover:border-[var(--border-strong)] hover:bg-[var(--bg-raised)] ui-transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] cursor-pointer"
        >
          <Plus className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} />
          <span className="hidden md:inline">Upload JSON</span>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          title={dark ? "Switch to light mode" : "Switch to dark mode"}
          aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
          className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] ui-transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] cursor-pointer"
        >
          {dark ? <Sun className="h-4 w-4" strokeWidth={1.5} /> : <Moon className="h-4 w-4" strokeWidth={1.5} />}
        </button>

        <div className="relative" ref={userRef}>
          <button
            type="button"
            onClick={() => setUserOpen((v) => !v)}
            className="flex h-8 items-center gap-2 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] px-2.5 text-[13px] font-medium text-[var(--text-primary)] hover:border-[var(--border-strong)] ui-transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] cursor-pointer"
          >
            <span className="flex h-5 w-5 items-center justify-center rounded bg-[var(--bg-raised)] border border-[var(--border-hairline)] text-[11px] font-medium text-[var(--text-secondary)] uppercase">
              {(user?.username || "U")[0]}
            </span>
            <span className="hidden md:inline max-w-[100px] truncate">
              {user?.username || "Offline"}
            </span>
            <ChevronDown className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.5} />
          </button>

          {userOpen && (
            <div className="absolute right-0 mt-2 w-52 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-card)] p-1.5 ui-popover-shadow z-50 animate-ui-enter">
              <button
                type="button"
                onClick={() => { setUserOpen(false); onViewChange("settings"); }}
                className="flex h-8 w-full items-center gap-2.5 rounded-lg px-2.5 text-[13px] font-normal text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
              >
                <KeyRound className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> MCP API keys
              </button>
              <button
                type="button"
                onClick={() => { setUserOpen(false); onViewChange("account"); }}
                className="flex h-8 w-full items-center gap-2.5 rounded-lg px-2.5 text-[13px] font-normal text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
              >
                <User className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> Account
              </button>
              {user && (
                <>
                  <div className="my-1 h-px bg-[var(--border-hairline)]" />
                  <button
                    type="button"
                    onClick={() => { setUserOpen(false); onLogout(); }}
                    className="flex h-8 w-full items-center gap-2.5 rounded-lg px-2.5 text-[13px] font-normal text-[var(--negative)] hover:bg-[var(--negative)]/10 ui-transition cursor-pointer"
                  >
                    <LogOut className="h-4 w-4" strokeWidth={1.5} /> Sign out
                  </button>
                </>
              )}
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
