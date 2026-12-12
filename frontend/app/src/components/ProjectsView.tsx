import React from "react";
import {
  Plus,
  Download,
  Trash2,
  Pencil,
  Network,
  Cloud,
  HardDrive,
  FileJson,
  Radar,
} from "lucide-react";
import type { LocalProject, ProjectInfo } from "../types";
import { SEV_COLORS, SEV_ORDER } from "../lib/constants";

interface Props {
  projects: ProjectInfo[];
  localProjects: LocalProject[];
  activeProjectId: string;
  activeLocalId: string;
  apiMode: boolean;
  onSelectServer: (id: string) => void;
  onSelectLocal: (id: string) => void;
  onRename: (id: string, currentName: string) => void;
  onDownload: (id: string) => void;
  onDelete: (id: string, name: string) => void;
  onOpenUpload: () => void;
  onOpenScan: () => void;
  onOpenGraph: () => void;
}

function humanBytes(n = 0) {
  const units = ["B", "KB", "MB", "GB"];
  let idx = 0;
  let v = n;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx++;
  }
  return `${idx ? v.toFixed(1) : v} ${units[idx]}`;
}

export const ProjectsView: React.FC<Props> = ({
  projects,
  localProjects,
  activeProjectId,
  activeLocalId,
  apiMode,
  onSelectServer,
  onSelectLocal,
  onRename,
  onDownload,
  onDelete,
  onOpenUpload,
  onOpenScan,
  onOpenGraph,
}) => {
  return (
    <div className="flex-1 overflow-y-auto px-6 py-8">
      <div className="mx-auto max-w-[1440px] space-y-6 animate-ui-enter">
        <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4 pb-2">
          <div>
            <h1 className="text-[28px] leading-[1.15] font-medium tracking-[-0.02em] text-[var(--text-primary)]">
              Projects and JSON reports
            </h1>
            <p className="mt-1.5 text-[13px] text-[var(--text-secondary)] max-w-2xl">
              Upload AWS security audit JSON reports and switch between them. The active project drives Overview, Attack Graph, Findings, and MCP tools.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onOpenScan}
              className="inline-flex h-9 items-center gap-2 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-card)] px-4 text-[13px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
            >
              <Radar className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> Scan AWS account
            </button>
            <button
              type="button"
              onClick={onOpenUpload}
              className="inline-flex h-9 items-center gap-2 rounded-lg bg-[var(--btn-primary-bg)] px-4 text-[13px] font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] ui-transition cursor-pointer"
            >
              <Plus className="h-4 w-4" strokeWidth={1.5} /> Upload JSON
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {projects.map((p) => {
            const isActive = apiMode && p.id === activeProjectId;
            const sc = p.severity_counts || {};
            return (
              <div
                key={p.id}
                className={`flex flex-col justify-between rounded-xl border p-5 ui-card-shadow ui-transition ${
                  isActive
                    ? "border-[var(--accent)]/60 bg-[var(--bg-card)] ui-active-highlight"
                    : "border-[var(--border-hairline)] bg-[var(--bg-card)] hover:border-[var(--border-strong)]"
                }`}
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <Cloud className="h-4 w-4 shrink-0 text-[var(--text-muted)]" strokeWidth={1.5} />
                      <h3 className="truncate text-sm font-medium text-[var(--text-primary)]" title={p.name}>
                        {p.name || p.id}
                      </h3>
                    </div>
                    {isActive && (
                      <span className="inline-flex items-center gap-1.5 rounded-md bg-[var(--accent-tint)] px-2 py-0.5 text-[11px] font-medium text-[var(--accent)]">
                        <span className="h-1.5 w-1.5 rounded-full bg-[var(--accent)]" />
                        Active
                      </span>
                    )}
                  </div>

                  <div className="mt-3 space-y-1.5 text-xs text-[var(--text-secondary)] tabular-nums">
                    <div className="flex items-center gap-1.5 truncate font-mono text-xs text-[var(--text-muted)]">
                      <FileJson className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
                      <span className="truncate">{p.filename || "report.json"}</span>
                      <span>· {humanBytes(p.bytes)}</span>
                    </div>
                    {p.profile && (
                      <div className="truncate">
                        Profile: <span className="font-mono text-[var(--text-primary)]">{p.profile}</span>
                        {p.regions ? ` (${p.regions})` : ""}
                      </div>
                    )}
                    <div>
                      Findings: <span className="font-mono font-medium text-[var(--text-primary)]">{(p.findings || 0).toLocaleString()}</span>
                      {" · "}
                      Gaps: <span className="font-mono font-medium text-[var(--text-primary)]">{(p.permission_gaps || 0).toLocaleString()}</span>
                    </div>
                    {p.uploaded_at && (
                      <div className="text-xs text-[var(--text-muted)] font-mono">
                        Uploaded {p.uploaded_at.replace("T", " ").slice(0, 19)}
                      </div>
                    )}
                  </div>

                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {SEV_ORDER.filter((s) => sc[s]).map((s) => (
                      <span
                        key={s}
                        className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)] tabular-nums"
                      >
                        <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: SEV_COLORS[s] }} />
                        {s.charAt(0) + s.slice(1).toLowerCase()} {sc[s]}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="mt-5 flex flex-wrap items-center gap-2 pt-3 border-t border-[var(--border-hairline)]">
                  {isActive ? (
                    <button
                      type="button"
                      onClick={onOpenGraph}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[var(--btn-primary-bg)] px-3 text-xs font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] ui-transition cursor-pointer"
                    >
                      <Network className="h-3.5 w-3.5" strokeWidth={1.5} /> Open graph
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => onSelectServer(p.id)}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-raised)] px-3 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)] ui-transition cursor-pointer"
                    >
                      Select project
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={() => onRename(p.id, p.name || p.id)}
                    title="Rename project"
                    aria-label="Rename project"
                    className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border-hairline)] text-[var(--text-muted)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
                  >
                    <Pencil className="h-3.5 w-3.5" strokeWidth={1.5} />
                  </button>
                  <button
                    type="button"
                    onClick={() => onDownload(p.id)}
                    title="Download JSON"
                    aria-label="Download JSON"
                    className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border-hairline)] text-[var(--text-muted)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
                  >
                    <Download className="h-3.5 w-3.5" strokeWidth={1.5} />
                  </button>
                  <button
                    type="button"
                    onClick={() => onDelete(p.id, p.name || p.id)}
                    title="Delete project"
                    aria-label="Delete project"
                    className="ml-auto flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border-hairline)] text-[var(--text-muted)] hover:border-[var(--negative)]/40 hover:text-[var(--negative)] hover:bg-[var(--negative)]/10 ui-transition cursor-pointer"
                  >
                    <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                  </button>
                </div>
              </div>
            );
          })}

          {localProjects.map((lp) => {
            const isActive = !apiMode && lp.id === activeLocalId;
            return (
              <div
                key={lp.id}
                className={`flex flex-col justify-between rounded-xl border p-5 ui-card-shadow ui-transition ${
                  isActive
                    ? "border-[var(--accent)]/60 bg-[var(--bg-card)] ui-active-highlight"
                    : "border-[var(--border-hairline)] bg-[var(--bg-card)]"
                }`}
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <HardDrive className="h-4 w-4 shrink-0 text-[var(--text-muted)]" strokeWidth={1.5} />
                      <h3 className="truncate text-sm font-medium text-[var(--text-primary)]">
                        {lp.name}
                      </h3>
                    </div>
                    <span className="rounded-md bg-[var(--bg-raised)] border border-[var(--border-hairline)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)]">
                      Local
                    </span>
                  </div>
                  <div className="mt-3 space-y-1 text-xs text-[var(--text-secondary)] tabular-nums">
                    <div>Profile: <span className="font-mono text-[var(--text-primary)]">{lp.profile}</span></div>
                    <div>Findings: <span className="font-mono font-medium text-[var(--text-primary)]">{lp.findings.toLocaleString()}</span> · browser only</div>
                  </div>
                </div>
                <div className="mt-5 pt-3 border-t border-[var(--border-hairline)]">
                  <button
                    type="button"
                    onClick={() => { onSelectLocal(lp.id); onOpenGraph(); }}
                    className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[var(--btn-primary-bg)] px-3 text-xs font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] ui-transition cursor-pointer"
                  >
                    <Network className="h-3.5 w-3.5" strokeWidth={1.5} /> Open local graph
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
