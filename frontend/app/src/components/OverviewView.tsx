import React from "react";
import {
  Network,
  Table2,
  FolderKanban,
  ArrowRight,
  AlertTriangle,
} from "lucide-react";
import type { ReportData, Severity, ViewName } from "../types";
import { DOMAIN_ORDER, MITRE, PHASE_COLORS, SEV_COLORS, SEV_ORDER } from "../lib/constants";
import { SeverityBadge } from "./SeverityBadge";

interface Props {
  data: ReportData | null;
  apiMode: boolean;
  onNavigate: (v: ViewName) => void;
  onJumpToDomain: (domain: string) => void;
  onJumpToCheck: (checkId: string, domain: string) => void;
  onOpenUpload: () => void;
}

const SEV_NAMES: Record<Severity, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  INFO: "Info",
};

export const OverviewView: React.FC<Props> = ({
  data,
  apiMode,
  onNavigate,
  onJumpToDomain,
  onJumpToCheck,
  onOpenUpload,
}) => {
  if (!data) {
    return (
      <div className="flex flex-1 items-center justify-center p-8">
        <div className="max-w-lg w-full rounded-2xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-8 text-center ui-card-shadow animate-ui-enter">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-raised)] text-[var(--text-secondary)]">
            <FolderKanban className="h-5 w-5" strokeWidth={1.5} />
          </div>
          <h2 className="text-lg font-medium text-[var(--text-primary)]">
            No active project report
          </h2>
          <p className="mt-2 text-sm text-[var(--text-secondary)] leading-relaxed">
            Scan an AWS account or upload an audit JSON report to map findings across MITRE ATT&amp;CK phases and attack paths.
          </p>
          <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate("scan")}
              className="h-9 rounded-lg bg-[var(--btn-primary-bg)] px-4 text-[13px] font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] ui-transition cursor-pointer"
            >
              Scan AWS account
            </button>
            <button
              type="button"
              onClick={onOpenUpload}
              className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-raised)] px-4 text-[13px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)] ui-transition cursor-pointer"
            >
              Upload JSON
            </button>
            <button
              type="button"
              onClick={() => onNavigate("projects")}
              className="h-9 px-2 text-[13px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
            >
              Manage projects
            </button>
          </div>
        </div>
      </div>
    );
  }

  const t = data.totals;
  const stats = [
    {
      label: "Critical",
      value: t.CRITICAL,
      meta: "Immediate exposure",
      color: SEV_COLORS.CRITICAL,
    },
    {
      label: "High",
      value: t.HIGH,
      meta: "Escalation paths",
      color: SEV_COLORS.HIGH,
    },
    {
      label: "Medium",
      value: t.MEDIUM,
      meta: "Hardening gaps",
      color: undefined,
    },
    {
      label: "Low & info",
      value: t.LOW + t.INFO,
      meta: `${t.LOW.toLocaleString()} low · ${t.INFO.toLocaleString()} info`,
      color: undefined,
    },
    {
      label: "Total findings",
      value: t.total,
      meta: `${t.gaps.toLocaleString()} permission gaps`,
      color: undefined,
    },
  ];

  const topChecks = Object.entries(data.domains)
    .flatMap(([dn, d]) =>
      (d.checksList || [])
        .filter((g) => g.worst === "CRITICAL" || g.worst === "HIGH")
        .map((g) => ({ ...g, domain: dn }))
    )
    .sort((a, b) => {
      const diff = SEV_ORDER.indexOf(a.worst) - SEV_ORDER.indexOf(b.worst);
      return diff || b.count - a.count;
    })
    .slice(0, 8);

  const scannedEntries = Object.entries(data.scanned_resources || {})
    .map(([cat, val]) => ({
      cat,
      count: Array.isArray(val) ? val.length : Number(val) || 0,
    }))
    .sort((a, b) => b.count - a.count);

  const maxPhase = Math.max(
    1,
    ...Object.values(data.domains).map((d) => d.total || 0)
  );

  return (
    <div className="flex-1 overflow-y-auto px-6 py-8">
      <div className="mx-auto max-w-[1440px] space-y-6 animate-ui-enter">
        {/* Page Header */}
        <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4 pb-2">
          <div>
            <div className="text-xs font-medium text-[var(--text-muted)]">
              {apiMode ? "Cloud workspace project" : "Local browser preview"}
            </div>
            <h1 className="mt-1 text-[28px] leading-[1.15] font-medium tracking-[-0.02em] text-[var(--text-primary)]">
              {data.project_name || data.profile}
            </h1>
            <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--text-secondary)] font-mono tabular-nums">
              <span>Account {data.profile}</span>
              {data.regions && <span>Regions {data.regions}</span>}
              {data.generated_at && (
                <span>Generated {data.generated_at.replace("T", " ").slice(0, 19)}</span>
              )}
              {data.resource_total != null && (
                <span>{data.resource_total.toLocaleString()} indexed resources</span>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onNavigate("graph")}
              className="inline-flex h-9 items-center gap-2 rounded-lg bg-[var(--btn-primary-bg)] px-4 text-[13px] font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] ui-transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] cursor-pointer"
            >
              <Network className="h-4 w-4" strokeWidth={1.5} /> Explore attack graph
            </button>
            <button
              type="button"
              onClick={() => onNavigate("findings")}
              className="inline-flex h-9 items-center gap-2 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-card)] px-4 text-[13px] font-medium text-[var(--text-primary)] hover:bg-[var(--bg-raised)] ui-transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)] cursor-pointer"
            >
              <Table2 className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> Browse findings
            </button>
          </div>
        </div>

        {/* Unified Severity Summary Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] divide-y sm:divide-y-0 sm:divide-x divide-[var(--border-hairline)] ui-card-shadow">
          {stats.map((s) => (
            <div key={s.label} className="p-5">
              <div className="flex items-center justify-between">
                <span className="text-[13px] font-normal text-[var(--text-secondary)]">
                  {s.label}
                </span>
              </div>
              <div
                className="mt-2 text-[28px] leading-none font-medium font-mono tabular-nums"
                style={{ color: s.color || "var(--text-primary)" }}
              >
                {s.value.toLocaleString()}
              </div>
              <div className="mt-2 text-xs text-[var(--text-muted)] tabular-nums">
                {s.meta}
              </div>
            </div>
          ))}
        </div>

        {/* Asymmetric Analytics: Main MITRE Chart (7 cols) + Ranked Vectors List (5 cols) */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Primary Chart: MITRE ATT&CK Phases */}
          <section className="lg:col-span-7 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-6 ui-card-shadow">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
              <div>
                <h2 className="text-[15px] font-medium text-[var(--text-primary)]">
                  Findings by MITRE ATT&amp;CK phase
                </h2>
                <p className="mt-0.5 text-xs text-[var(--text-muted)]">
                  Select a phase to inspect its checks in the attack graph
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-[11px] text-[var(--text-muted)]">
                {SEV_ORDER.map((s) => (
                  <span key={s} className="inline-flex items-center gap-1.5">
                    <span
                      className="h-2 w-2 rounded-[2px]"
                      style={{ backgroundColor: SEV_COLORS[s] }}
                    />
                    {SEV_NAMES[s]}
                  </span>
                ))}
              </div>
            </div>

            <div className="space-y-1">
              {[...DOMAIN_ORDER, "Other"].map((dn) => {
                const d = data.domains[dn];
                if (!d) return null;
                const total = d.total || 0;
                const widthPct = Math.max(3, Math.round((total / maxPhase) * 100));
                return (
                  <button
                    key={dn}
                    type="button"
                    onClick={() => onJumpToDomain(dn)}
                    className="w-full text-left group cursor-pointer rounded-lg px-3 py-2.5 -mx-3 hover:bg-[var(--bg-raised)] ui-transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)]"
                  >
                    <div className="flex items-center justify-between text-[13px] mb-2">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <span
                          className="h-2.5 w-2.5 rounded-[2px] shrink-0"
                          style={{ backgroundColor: PHASE_COLORS[dn] || "#85858b" }}
                        />
                        {MITRE[dn] && (
                          <span className="w-14 shrink-0 font-mono text-xs text-[var(--text-muted)] tabular-nums">
                            {MITRE[dn]}
                          </span>
                        )}
                        <span className="font-medium text-[var(--text-primary)] group-hover:text-[var(--accent)] ui-transition truncate">
                          {dn}
                        </span>
                      </div>
                      <span className="font-mono text-xs font-medium text-[var(--text-secondary)] tabular-nums ml-3">
                        {total.toLocaleString()}
                      </span>
                    </div>
                    <div className="h-2 w-full rounded-[2px] bg-[var(--bg-deep)] overflow-hidden">
                      <div
                        className="flex h-full gap-px overflow-hidden rounded-[2px]"
                        style={{ width: `${widthPct}%` }}
                      >
                        {SEV_ORDER.map((s: Severity) => {
                          const cnt = d.counts[s] || 0;
                          if (!cnt || !total) return null;
                          return (
                            <div
                              key={s}
                              style={{
                                width: `${(cnt / total) * 100}%`,
                                backgroundColor: SEV_COLORS[s],
                              }}
                              title={`${SEV_NAMES[s]}: ${cnt}`}
                            />
                          );
                        })}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Secondary Block: Ranked Highest-Risk Vectors */}
          <section className="lg:col-span-5 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-6 ui-card-shadow">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h2 className="text-[15px] font-medium text-[var(--text-primary)]">
                  Highest-risk vectors
                </h2>
                <p className="mt-0.5 text-xs text-[var(--text-muted)]">
                  Critical and high checks ranked by count
                </p>
              </div>
            </div>

            {topChecks.length === 0 ? (
              <div className="flex flex-col items-center justify-center py-12 text-center text-xs text-[var(--text-muted)]">
                <AlertTriangle className="h-6 w-6 text-[var(--text-muted)] mb-2" strokeWidth={1.5} />
                No critical or high findings in this report
              </div>
            ) : (
              <div className="divide-y divide-[var(--border-hairline)] -mx-2">
                {topChecks.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => onJumpToCheck(c.id, c.domain)}
                    className="flex w-full items-center justify-between gap-3 px-2 py-3 text-left hover:bg-[var(--bg-raised)] rounded-lg ui-transition cursor-pointer group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent)]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={c.worst} />
                        <span className="truncate text-[13px] font-medium text-[var(--text-primary)] group-hover:text-[var(--accent)] ui-transition">
                          {c.check}
                        </span>
                      </div>
                      <div className="mt-1 flex items-center gap-1.5 text-xs text-[var(--text-muted)] truncate">
                        <span>{c.domain}</span>
                        <span>·</span>
                        <span>{c.svc}</span>
                        {c.samples[0] && (
                          <>
                            <span>·</span>
                            <span className="font-mono truncate">{c.samples[0]}</span>
                          </>
                        )}
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="font-mono text-xs font-medium text-[var(--text-secondary)] tabular-nums">
                        {c.count.toLocaleString()}
                      </span>
                      <ArrowRight className="h-3.5 w-3.5 text-[var(--text-muted)] group-hover:text-[var(--accent)] ui-transition" strokeWidth={1.5} />
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>
        </div>

        {/* Scanned Resources Inventory */}
        <section className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-6 ui-card-shadow">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-[15px] font-medium text-[var(--text-primary)]">
              Scanned AWS inventory
            </h2>
            <span className="text-xs font-mono text-[var(--text-muted)] tabular-nums">
              {scannedEntries.length} resource categories
            </span>
          </div>
          {scannedEntries.length === 0 ? (
            <p className="text-xs text-[var(--text-muted)]">No scanned resource inventory in this report.</p>
          ) : (
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-6 gap-2">
              {scannedEntries.map((r) => (
                <div
                  key={r.cat}
                  className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-3 py-2.5"
                >
                  <div className="truncate text-xs text-[var(--text-secondary)]" title={r.cat}>
                    {r.cat}
                  </div>
                  <div className="mt-1 font-mono text-base font-medium text-[var(--text-primary)] tabular-nums">
                    {r.count.toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
