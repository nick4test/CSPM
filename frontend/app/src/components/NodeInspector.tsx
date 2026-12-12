import React, { useState } from "react";
import {
  Copy,
  Check,
  ChevronRight,
  Terminal,
  AlertTriangle,
  Shield,
  Layers,
  Expand,
  Shrink,
  Loader2,
} from "lucide-react";
import type {
  CheckGroup,
  FindingItem,
  InspectTarget,
  ReportData,
  Severity,
} from "../types";
import {
  DOMAIN_ORDER,
  EXPLOIT_TIPS,
  MITRE,
  SEV_COLORS,
  SEV_ORDER,
} from "../lib/constants";
import { SeverityBadge } from "./SeverityBadge";

interface Props {
  data: ReportData;
  target: InspectTarget | null;
  expandedChecks: Set<string>;
  loadingChecks: Set<string>;
  onJumpNode: (nodeId: string) => void;
  onToggleCheck: (checkId: string) => void;
  onLoadCheckDetails: (checkId: string) => void;
}

function getExploitSteps(check: string, detail: string, raw?: Record<string, unknown>): string[] {
  if (raw) {
    for (const k of [
      "poc", "steps", "exploitation", "exploit", "commands",
      "commands_to_reproduce", "attack", "how_to_exploit", "validation", "reproduce",
    ]) {
      const val = raw[k];
      if (Array.isArray(val) && val.length) return val.map(String);
      if (typeof val === "string" && val.trim()) {
        return val.split(/\r?\n+/).map((x) => x.trim()).filter(Boolean);
      }
    }
  }
  const hay = `${check} ${detail}`;
  for (const tip of EXPLOIT_TIPS) {
    if (tip.re.test(hay)) return tip.steps;
  }
  return [
    `Target: ${check} (${detail || "inspect resource"})`,
    "Verify reachability from your network or IAM position",
    "Invoke the relevant AWS/network operation and confirm exposure",
    "Chain findings into adjacent MITRE ATT&CK phases and remediate",
  ];
}

function isCommandStep(s: string): boolean {
  return /\b(nmap|aws|curl|wget|hydra|ssh|scp|xfreerdp|sqlmap|impacket|openssl|python3?|bash|lftp)\b/i.test(s) ||
    /:\/\//.test(s) || /--no-sign/.test(s);
}

const SevDistributionBar: React.FC<{ counts: Record<string, number> }> = ({ counts }) => {
  const total = Math.max(1, SEV_ORDER.reduce((a, s) => a + (counts[s] || 0), 0));
  return (
    <div className="flex h-1.5 w-full overflow-hidden rounded-[2px] bg-[var(--bg-deep)] gap-px">
      {SEV_ORDER.map((s: Severity) => {
        const n = counts[s] || 0;
        if (!n) return null;
        return (
          <div
            key={s}
            style={{ width: `${(n / total) * 100}%`, backgroundColor: SEV_COLORS[s] }}
            title={`${s}: ${n}`}
          />
        );
      })}
    </div>
  );
};

export const NodeInspector: React.FC<Props> = ({
  data,
  target,
  expandedChecks,
  loadingChecks,
  onJumpNode,
  onToggleCheck,
  onLoadCheckDetails,
}) => {
  const [copied, setCopied] = useState(false);

  if (!target) {
    return (
      <div className="flex h-full flex-col items-center justify-center p-6 text-center text-xs text-[var(--text-muted)]">
        <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] text-[var(--text-muted)]">
          <Shield className="h-5 w-5" strokeWidth={1.5} />
        </div>
        <p className="text-[13px] font-medium text-[var(--text-primary)]">
          Select a graph node
        </p>
        <p className="mt-1.5 leading-relaxed max-w-[240px]">
          Click any phase, check, or finding node to inspect resources, MITRE paths, and CLI validation steps. Double-click a check node to expand its findings.
        </p>
      </div>
    );
  }

  const copyText = (text: string) => {
    navigator.clipboard?.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const findCheck = (id: string): CheckGroup | undefined => {
    for (const d of Object.values(data.domains)) {
      const hit = d.checksList.find((c) => c.id === id);
      if (hit) return hit;
    }
    return undefined;
  };

  const renderExploitBox = (check: string, detail: string, raw?: Record<string, unknown>) => {
    const steps = getExploitSteps(check, detail, raw);
    const impact = raw ? String(raw.impact || raw.business_impact || raw.risk || "") : "";
    return (
      <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-4 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-medium text-[var(--text-primary)]">
            <Terminal className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> Validation steps
          </div>
          <button
            type="button"
            onClick={() => copyText(steps.join("\n"))}
            className="inline-flex h-7 items-center gap-1.5 rounded-md border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-2 text-[11px] font-medium text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-[var(--positive)]" strokeWidth={1.5} /> : <Copy className="h-3.5 w-3.5" strokeWidth={1.5} />}
            {copied ? "Copied" : "Copy"}
          </button>
        </div>
        <ol className="space-y-1.5">
          {steps.map((s, idx) => (
            <li
              key={idx}
              className={`rounded-lg border px-2.5 py-2 text-[11px] font-mono leading-relaxed break-words ${
                isCommandStep(s)
                  ? "border-[var(--accent)]/25 bg-[var(--accent-tint)] text-[var(--text-primary)]"
                  : "border-[var(--border-hairline)] bg-[var(--bg-deep)] text-[var(--text-secondary)]"
              }`}
            >
              <span className="mr-2 inline-flex h-4 w-4 items-center justify-center rounded border border-[var(--border-hairline)] bg-[var(--bg-raised)] text-[10px] font-medium text-[var(--text-secondary)] tabular-nums">
                {idx + 1}
              </span>
              {s}
            </li>
          ))}
        </ol>
        {impact && (
          <div className="text-xs text-[var(--sev-high)]">
            <span className="font-medium">Impact:</span> {impact}
          </div>
        )}
      </div>
    );
  };

  const renderPathBreadcrumbs = (domain?: string, leafId?: string, leafLabel?: string) => {
    const steps: { id: string; title: string; sub: string }[] = [
      { id: "attacker", title: "Attacker", sub: "External entry point" },
      { id: "acct", title: "AWS account", sub: data.profile },
    ];
    if (domain) {
      const upto = DOMAIN_ORDER.indexOf(domain);
      const list = upto >= 0 ? DOMAIN_ORDER.slice(0, upto + 1) : [domain];
      for (const dn of list) {
        if (data.domains[dn]) {
          steps.push({
            id: `d:${dn}`,
            title: dn,
            sub: `${data.domains[dn].total} findings · ${MITRE[dn] || ""}`,
          });
        }
      }
    }
    if (leafId && leafLabel) {
      steps.push({ id: leafId, title: leafLabel, sub: "Selected node" });
    }
    return (
      <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-4 space-y-2.5">
        <div className="text-xs font-medium text-[var(--text-primary)]">
          Attack path chain
        </div>
        <div className="space-y-1">
          {steps.map((s, idx) => (
            <React.Fragment key={`${s.id}-${idx}`}>
              <button
                type="button"
                onClick={() => onJumpNode(s.id)}
                className="flex w-full items-center justify-between rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-3 py-2 text-left hover:border-[var(--border-strong)] hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
              >
                <div className="min-w-0">
                  <div className="truncate text-xs font-medium text-[var(--text-primary)]">
                    {s.title}
                  </div>
                  <div className="truncate text-[11px] text-[var(--text-muted)] tabular-nums">
                    {s.sub}
                  </div>
                </div>
                <ChevronRight className="h-4 w-4 shrink-0 text-[var(--text-muted)]" strokeWidth={1.5} />
              </button>
              {idx < steps.length - 1 && (
                <div className="pl-3 text-[11px] font-mono text-[var(--text-muted)] leading-none py-0.5">↓</div>
              )}
            </React.Fragment>
          ))}
        </div>
      </div>
    );
  };

  if (target.kind === "attacker") {
    const t = data.totals;
    return (
      <div className="space-y-4 p-4 overflow-y-auto h-full">
        <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-4 space-y-3">
          <div className="text-xs font-medium text-[var(--sev-critical)]">
            Threat actor entry point
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            <div className="rounded-lg bg-[var(--bg-deep)] p-3 border border-[var(--border-hairline)]">
              <div className="text-xs text-[var(--text-muted)]">Critical</div>
              <div className="mt-1 font-mono text-lg font-medium text-[var(--sev-critical)] tabular-nums">{t.CRITICAL}</div>
            </div>
            <div className="rounded-lg bg-[var(--bg-deep)] p-3 border border-[var(--border-hairline)]">
              <div className="text-xs text-[var(--text-muted)]">High</div>
              <div className="mt-1 font-mono text-lg font-medium text-[var(--sev-high)] tabular-nums">{t.HIGH}</div>
            </div>
          </div>
          <SevDistributionBar counts={t as unknown as Record<string, number>} />
        </div>
        {renderPathBreadcrumbs()}
      </div>
    );
  }

  if (target.kind === "acct") {
    const allGaps: FindingItem[] = Object.values(data.domains).flatMap((d) => d.gaps || []);
    return (
      <div className="space-y-4 p-4 overflow-y-auto h-full">
        <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-4 space-y-2.5 text-xs">
          <div className="text-xs font-medium text-[var(--text-muted)]">
            AWS account target
          </div>
          <div className="font-medium text-sm text-[var(--text-primary)]">{data.profile}</div>
          {data.regions && <div className="font-mono text-xs text-[var(--text-muted)]">Regions: {data.regions}</div>}
          <div className="pt-1"><SevDistributionBar counts={data.totals as unknown as Record<string, number>} /></div>
        </div>

        {allGaps.length > 0 && (
          <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-4 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-medium text-[var(--text-primary)]">
              <AlertTriangle className="h-4 w-4 text-[var(--sev-high)]" strokeWidth={1.5} /> Permission gaps ({allGaps.length})
            </div>
            <div className="max-h-72 overflow-y-auto space-y-1.5">
              {allGaps.map((g, i) => (
                <div key={i} className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] p-2.5 text-xs">
                  <div className="font-medium text-[var(--text-primary)]">{g.check}</div>
                  {g.detail && <div className="text-[var(--text-secondary)] mt-1 text-[11px]">{g.detail}</div>}
                </div>
              ))}
            </div>
          </div>
        )}
        {renderPathBreadcrumbs()}
      </div>
    );
  }

  if (target.kind === "domain") {
    const dom = data.domains[target.domain];
    if (!dom) return null;
    const checks = [...dom.checksList].sort(
      (a, b) => SEV_ORDER.indexOf(a.worst) - SEV_ORDER.indexOf(b.worst) || b.count - a.count
    );
    return (
      <div className="space-y-4 p-4 overflow-y-auto h-full">
        <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-medium text-[var(--text-primary)]">
              <Layers className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> {dom.domain}
            </div>
            <SeverityBadge severity={dom.worst} />
          </div>
          <div className="flex items-center gap-2 text-xs text-[var(--text-muted)] tabular-nums">
            {dom.mitre && (
              <span className="rounded bg-[var(--bg-raised)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--text-secondary)]">
                {dom.mitre}
              </span>
            )}
            <span>{dom.total} findings · {checks.length} checks</span>
          </div>
          <SevDistributionBar counts={dom.counts} />
        </div>

        <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-4 space-y-2.5">
          <div className="text-xs font-medium text-[var(--text-primary)] tabular-nums">
            Checks in phase ({checks.length})
          </div>
          <div className="max-h-72 overflow-y-auto space-y-1.5">
            {checks.map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => onJumpNode(c.id)}
                className="flex w-full items-center justify-between gap-2 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-2.5 py-2 text-left hover:border-[var(--border-strong)] hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={c.worst} />
                    <span className="truncate text-xs font-medium text-[var(--text-primary)]">
                      {c.check}
                    </span>
                  </div>
                </div>
                <span className="font-mono text-xs font-medium text-[var(--text-secondary)] tabular-nums">{c.count}</span>
              </button>
            ))}
          </div>
        </div>

        {renderPathBreadcrumbs(dom.domain)}
      </div>
    );
  }

  if (target.kind === "check") {
    const grp = findCheck(target.id);
    if (!grp) return null;
    const isExpanded = expandedChecks.has(grp.id);
    const isLoading = loadingChecks.has(grp.id);
    return (
      <div className="space-y-4 p-4 overflow-y-auto h-full">
        <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-4 space-y-3">
          <div className="flex items-start justify-between gap-2">
            <h3 className="text-sm font-medium text-[var(--text-primary)] leading-snug">
              {grp.check}
            </h3>
            <SeverityBadge severity={grp.worst} />
          </div>
          <div className="flex flex-wrap gap-2 text-xs text-[var(--text-muted)] tabular-nums">
            <span>Phase: <span className="text-[var(--text-primary)] font-medium">{target.domain}</span></span>
            <span>·</span>
            <span>Service: <span className="text-[var(--text-primary)] font-medium">{grp.svc}</span></span>
            <span>·</span>
            <span>{grp.count} findings</span>
          </div>
          <SevDistributionBar counts={grp.counts} />
          <div className="flex flex-wrap gap-2 pt-1">
            <button
              type="button"
              disabled={isLoading}
              onClick={() => onToggleCheck(grp.id)}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[var(--btn-primary-bg)] px-3 text-xs font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] disabled:opacity-50 ui-transition cursor-pointer"
            >
              {isLoading ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.5} />
              ) : isExpanded ? (
                <Shrink className="h-3.5 w-3.5" strokeWidth={1.5} />
              ) : (
                <Expand className="h-3.5 w-3.5" strokeWidth={1.5} />
              )}
              {isExpanded ? "Collapse findings" : `Expand ${grp.count} findings`}
            </button>
            {!grp.loaded && (
              <button
                type="button"
                disabled={isLoading}
                onClick={() => onLoadCheckDetails(grp.id)}
                className="h-8 rounded-lg border border-[var(--border-strong)] px-3 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
              >
                Load details
              </button>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-4 space-y-2.5">
          <div className="text-xs font-medium text-[var(--text-primary)] tabular-nums">
            Affected resources ({grp.samples.length})
          </div>
          <div className="max-h-60 overflow-y-auto space-y-1.5">
            {grp.samples.map((res, idx) => {
              const hit = grp.findings.find((f) => f.resource === res);
              return (
                <div
                  key={`${res}-${idx}`}
                  className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] p-2.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-medium text-[var(--text-primary)] break-all">
                      {res}
                    </span>
                    {hit && <SeverityBadge severity={hit.severity} />}
                  </div>
                  {hit?.detail && <div className="text-[var(--text-secondary)] mt-1 text-[11px]">{hit.detail}</div>}
                  {hit?.ref && <div className="text-[var(--accent)] mt-1 text-[11px]">Fix: {hit.ref}</div>}
                </div>
              );
            })}
          </div>
        </div>

        {renderExploitBox(
          grp.check,
          grp.findings[0]?.detail || grp.sampleDetail,
          grp.findings[0]?.raw
        )}
        {renderPathBreadcrumbs(target.domain, grp.id, grp.check)}
      </div>
    );
  }

  // Finding node
  return (
    <div className="space-y-4 p-4 overflow-y-auto h-full">
      <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-4 space-y-3 text-xs">
        <div className="flex items-center justify-between gap-2">
          <SeverityBadge severity={target.severity} size="md" />
          <span className="font-mono text-xs text-[var(--text-muted)]">
            {target.svc} · {target.domain}
          </span>
        </div>
        <h3 className="text-sm font-medium text-[var(--text-primary)]">{target.check}</h3>
        <div className="rounded-lg bg-[var(--bg-deep)] border border-[var(--border-hairline)] p-2.5 font-mono text-xs text-[var(--text-primary)] break-all">
          {target.resource || "(account)"}
        </div>
        {target.detail && (
          <div className="text-[var(--text-secondary)] leading-relaxed">
            <span className="font-medium text-[var(--text-muted)] block mb-1">Detail</span>
            {target.detail}
          </div>
        )}
        {target.ref && (
          <div className="text-[var(--accent)] leading-relaxed">
            <span className="font-medium text-[var(--text-muted)] block mb-1">Remediation</span>
            {target.ref}
          </div>
        )}
      </div>

      {renderExploitBox(target.check, target.detail, target.raw)}
      {renderPathBreadcrumbs(target.domain, target.id, target.resource || target.check)}
    </div>
  );
};
