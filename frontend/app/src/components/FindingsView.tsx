import React, { useEffect, useMemo, useState } from "react";
import {
  Search,
  Download,
  ChevronLeft,
  ChevronRight,
  ArrowUpDown,
  ExternalLink,
} from "lucide-react";
import type { FlatRecord, ReportData, Severity } from "../types";
import { DOMAIN_ORDER, SEV_ORDER } from "../lib/constants";
import { apiFetch } from "../lib/api";
import { evalQuery, parseQuery } from "../lib/qengine";
import { SeverityBadge } from "./SeverityBadge";

interface Props {
  data: ReportData | null;
  apiMode: boolean;
  externalQuery: string;
  onJumpToCheck: (checkId: string, domain: string, findingId?: string) => void;
}

const PAGE_SIZE = 100;

function csvCell(v: unknown): string {
  const s = String(v ?? "");
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function downloadBlob(name: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export const FindingsView: React.FC<Props> = ({
  data,
  apiMode,
  externalQuery,
  onJumpToCheck,
}) => {
  const [q, setQ] = useState(externalQuery);
  const [dom, setDom] = useState("");
  const [sev, setSev] = useState("");
  const [gap, setGap] = useState("");
  const [sort, setSort] = useState("severity");
  const [dir, setDir] = useState<1 | -1>(1);
  const [page, setPage] = useState(0);

  const [apiRows, setApiRows] = useState<FlatRecord[]>([]);
  const [apiTotal, setApiTotal] = useState(0);
  const [apiMs, setApiMs] = useState(0);
  const [error, setError] = useState("");

  useEffect(() => {
    setQ(externalQuery);
    setPage(0);
  }, [externalQuery]);

  useEffect(() => {
    if (!apiMode || !data) return;
    let alive = true;
    setError("");
    apiFetch<{ rows: FlatRecord[]; total: number; ms: number; error?: string }>("/findings", {
      params: {
        project: data.project_id,
        q,
        dom,
        sev,
        gap,
        sort,
        dir,
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      },
    })
      .then((res) => {
        if (!alive) return;
        if (res.error) {
          setError(res.error);
          setApiRows([]);
          setApiTotal(0);
        } else {
          setApiRows(res.rows);
          setApiTotal(res.total);
          setApiMs(res.ms);
        }
      })
      .catch((e) => {
        if (alive) setError(e instanceof Error ? e.message : "Failed to load findings");
      });
    return () => { alive = false; };
  }, [apiMode, data, q, dom, sev, gap, sort, dir, page]);

  const localResult = useMemo(() => {
    if (apiMode || !data?.flat) return { rows: [], total: 0 };
    let ast = null;
    if (q.trim()) {
      try {
        ast = parseQuery(q);
      } catch {
        ast = null;
      }
    }
    const filtered = data.flat.filter((r) => {
      if (ast && !evalQuery(ast, r)) return false;
      if (!ast && q.trim()) {
        const hay = `${r.check} ${r.resource} ${r.detail} ${r.ref} ${r.svc} ${r.domain}`.toLowerCase();
        if (!hay.includes(q.trim().toLowerCase())) return false;
      }
      if (dom && r.domain !== dom) return false;
      if (sev && r.severity !== sev) return false;
      if (gap === "f" && r.gap) return false;
      if (gap === "g" && !r.gap) return false;
      return true;
    });

    filtered.sort((a, b) => {
      if (sort === "domain") return a.domain.localeCompare(b.domain) * dir;
      if (sort === "check") return a.check.localeCompare(b.check) * dir;
      if (sort === "svc") return a.svc.localeCompare(b.svc) * dir;
      if (sort === "resource") return a.resource.localeCompare(b.resource) * dir;
      const d = (SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)) * dir;
      return d || a.check.localeCompare(b.check);
    });

    return {
      rows: filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE),
      total: filtered.length,
    };
  }, [apiMode, data, q, dom, sev, gap, sort, dir, page]);

  const rows = apiMode ? apiRows : localResult.rows;
  const total = apiMode ? apiTotal : localResult.total;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const toggleSort = (col: string) => {
    if (sort === col) setDir((d) => (d === 1 ? -1 : 1));
    else {
      setSort(col);
      setDir(1);
    }
    setPage(0);
  };

  const handleExport = async (fmt: "csv" | "json") => {
    if (!data) return;
    let exportList = rows;
    if (apiMode) {
      const res = await apiFetch<{ rows: FlatRecord[] }>("/findings", {
        params: { project: data.project_id, q, dom, sev, gap, sort, dir, limit: 5000, offset: 0 },
      });
      exportList = res.rows;
    } else if (data.flat) {
      exportList = data.flat;
    }

    if (fmt === "csv") {
      const header = "severity,phase,mitre,check,service,resource,detail,remediation,type";
      const lines = exportList.map((r) =>
        [r.severity, r.domain, r.mitre, r.check, r.svc, r.resource, r.detail, r.ref, r.gap ? "permission_gap" : "finding"]
          .map(csvCell)
          .join(",")
      );
      downloadBlob("cspm-findings.csv", [header, ...lines].join("\n"), "text/csv;charset=utf-8");
    } else {
      downloadBlob(
        "cspm-findings.json",
        JSON.stringify({ project: data.project_name, count: exportList.length, entries: exportList }, null, 2),
        "application/json"
      );
    }
  };

  if (!data) {
    return (
      <div className="flex flex-1 items-center justify-center text-sm text-[var(--text-muted)]">
        Load or select a project report to inspect findings.
      </div>
    );
  }

  const domains = [...DOMAIN_ORDER, "Other"].filter((d) => data.domains[d]);

  return (
    <div className="flex flex-1 flex-col overflow-hidden">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2 border-b border-[var(--border-hairline)] bg-[var(--bg-deep)] px-6 py-3">
        <div className="relative flex-1 min-w-[220px] max-w-md">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} />
          <input
            type="text"
            value={q}
            onChange={(e) => { setQ(e.target.value); setPage(0); }}
            placeholder="Search (e.g. sev:critical,high svc:s3)"
            className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-page)] pl-9 pr-3 text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none ui-transition"
          />
        </div>

        <select
          value={dom}
          onChange={(e) => { setDom(e.target.value); setPage(0); }}
          className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-page)] px-3 text-xs text-[var(--text-primary)] focus:border-[var(--accent)] focus:outline-none"
        >
          <option value="">All phases</option>
          {domains.map((d) => <option key={d} value={d}>{d}</option>)}
        </select>

        <select
          value={sev}
          onChange={(e) => { setSev(e.target.value); setPage(0); }}
          className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-page)] px-3 text-xs text-[var(--text-primary)] focus:border-[var(--accent)] focus:outline-none"
        >
          <option value="">All severities</option>
          {SEV_ORDER.map((s: Severity) => <option key={s} value={s}>{s.charAt(0) + s.slice(1).toLowerCase()}</option>)}
        </select>

        <select
          value={gap}
          onChange={(e) => { setGap(e.target.value); setPage(0); }}
          className="h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-page)] px-3 text-xs text-[var(--text-primary)] focus:border-[var(--accent)] focus:outline-none"
        >
          <option value="">All types</option>
          <option value="f">Findings only</option>
          <option value="g">Permission gaps</option>
        </select>

        <div className="ml-auto flex items-center gap-2">
          <span className="text-xs font-mono text-[var(--text-muted)] tabular-nums pr-2">
            {total.toLocaleString()} matches{apiMode ? ` · ${apiMs}ms` : ""}
          </span>
          <button
            type="button"
            onClick={() => handleExport("csv")}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-card)] px-3 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
          >
            <Download className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.5} /> CSV
          </button>
          <button
            type="button"
            onClick={() => handleExport("json")}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-card)] px-3 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
          >
            <Download className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.5} /> JSON
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-[var(--negative)]/10 border-b border-[var(--negative)]/25 px-6 py-2 text-xs text-[var(--negative)]">
          Query error: {error}
        </div>
      )}

      {/* Table */}
      <div className="flex-1 overflow-auto bg-[var(--bg-page)]">
        <table className="w-full border-collapse text-left text-[13px]">
          <thead className="sticky top-0 z-10 bg-[var(--bg-deep)] border-b border-[var(--border-hairline)] text-xs font-medium text-[var(--text-muted)]">
            <tr>
              {[
                { key: "severity", label: "Severity" },
                { key: "domain", label: "MITRE phase" },
                { key: "check", label: "Check" },
                { key: "svc", label: "Service" },
                { key: "resource", label: "Resource" },
              ].map((col) => (
                <th
                  key={col.key}
                  onClick={() => toggleSort(col.key)}
                  className="px-4 py-3 cursor-pointer hover:text-[var(--text-primary)] select-none whitespace-nowrap ui-transition"
                >
                  <span className="inline-flex items-center gap-1.5">
                    {col.label}
                    <ArrowUpDown className="h-3.5 w-3.5 opacity-60" strokeWidth={1.5} />
                  </span>
                </th>
              ))}
              <th className="px-4 py-3 font-medium">Detail</th>
              <th className="px-4 py-3 font-medium">Remediation</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--border-hairline)]">
            {rows.map((r) => (
              <tr
                key={`${r.i}-${r.checkId}-${r.resource}`}
                onClick={() => r.checkId && onJumpToCheck(r.checkId, r.domain, r.findingId)}
                className={`ui-transition ${
                  r.checkId
                    ? "cursor-pointer hover:bg-[var(--bg-card)]"
                    : "opacity-75"
                }`}
              >
                <td className="px-4 py-3 whitespace-nowrap">
                  <SeverityBadge
                    severity={r.gap ? "INFO" : r.severity}
                    label={r.gap ? "Gap" : r.severity}
                  />
                </td>
                <td className="px-4 py-3 whitespace-nowrap">
                  <div className="text-xs font-medium text-[var(--text-primary)]">{r.domain}</div>
                  {r.mitre && (
                    <span className="font-mono text-[11px] text-[var(--text-muted)] tabular-nums">{r.mitre}</span>
                  )}
                </td>
                <td className="px-4 py-3 font-medium text-[var(--text-primary)] max-w-[260px]">
                  <div className="flex items-center gap-1.5">
                    <span className="truncate text-xs" title={r.check}>{r.check}</span>
                    {r.checkId && <ExternalLink className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" strokeWidth={1.5} />}
                  </div>
                </td>
                <td className="px-4 py-3 whitespace-nowrap text-xs text-[var(--text-secondary)]">
                  {r.svc || "—"}
                </td>
                <td className="px-4 py-3 font-mono text-xs text-[var(--text-primary)] max-w-[260px] break-all">
                  {r.resource || "—"}
                </td>
                <td className="px-4 py-3 text-xs text-[var(--text-secondary)] max-w-[320px]">
                  {r.detail || "—"}
                </td>
                <td className="px-4 py-3 text-xs text-[var(--accent)] max-w-[280px]">
                  {r.ref || "—"}
                </td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-12 text-center text-sm text-[var(--text-muted)]">
                  No findings match the current filters
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination Footer */}
      <div className="flex items-center justify-between border-t border-[var(--border-hairline)] bg-[var(--bg-deep)] px-6 py-2.5 text-xs text-[var(--text-muted)] tabular-nums">
        <div>
          Page <span className="font-medium text-[var(--text-primary)]">{page + 1}</span> of{" "}
          <span className="font-medium text-[var(--text-primary)]">{totalPages}</span>
          {" · "}Select any row to open in Attack Graph
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={page === 0}
            onClick={() => setPage((p) => Math.max(0, p - 1))}
            className="inline-flex h-8 items-center gap-1 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-card)] px-2.5 font-medium text-[var(--text-primary)] disabled:opacity-40 hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
          >
            <ChevronLeft className="h-3.5 w-3.5" strokeWidth={1.5} /> Prev
          </button>
          <button
            type="button"
            disabled={page + 1 >= totalPages}
            onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
            className="inline-flex h-8 items-center gap-1 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-card)] px-2.5 font-medium text-[var(--text-primary)] disabled:opacity-40 hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
          >
            Next <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.5} />
          </button>
        </div>
      </div>
    </div>
  );
};
