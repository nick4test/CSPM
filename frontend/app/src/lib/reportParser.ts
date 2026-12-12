import type {
  CheckGroup,
  DomainData,
  FindingItem,
  FlatRecord,
  ReportData,
  ReportTotals,
  ResourceRow,
  Severity,
} from "../types";
import {
  classifyService,
  DOMAIN_CHECKS,
  DOMAIN_ORDER,
  MITRE,
  SEV_ORDER,
} from "./constants";

const SEV_ALIASES: Record<string, Severity> = {
  CRIT: "CRITICAL",
  CRITICAL: "CRITICAL",
  HIGH: "HIGH",
  ERROR: "HIGH",
  ERR: "HIGH",
  MED: "MEDIUM",
  MEDIUM: "MEDIUM",
  WARN: "MEDIUM",
  WARNING: "MEDIUM",
  MODERATE: "MEDIUM",
  LOW: "LOW",
  INFO: "INFO",
  INFORMATIONAL: "INFO",
  NONE: "INFO",
  "": "INFO",
};

export function normSeverity(s: unknown): Severity {
  const key = String(s ?? "").trim().toUpperCase();
  return SEV_ALIASES[key] || "INFO";
}

function asText(v: unknown): string {
  if (v == null) return "";
  if (typeof v === "string") return v;
  if (Array.isArray(v)) return v.map(asText).filter(Boolean).join(", ");
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    return asText(o.id ?? o.name ?? o.arn ?? o.resource ?? JSON.stringify(o));
  }
  return String(v);
}

function classifyDomain(check: string, c2d: Record<string, string>, isGap: boolean): string {
  if (c2d[check]) return c2d[check];
  const low = check.toLowerCase();
  if (isGap || / (failed|denied)$/.test(low)) return "Defense Evasion";
  if (/public|unrestricted|internet facing|listener|wildcard principal/.test(low)) return "Initial Access";
  if (/password|secret|kms|cmk|imds|key pair|serial/.test(low)) return "Credential Access";
  if (/admin|poweruser|privilege|boundary|inline/.test(low)) return "Privilege Escalation";
  if (/trail|logging|log|launch-wizard/.test(low)) return "Defense Evasion";
  if (/vpc|nacl|endpoint|stale role/.test(low)) return "Lateral Movement";
  if (/exfil|snapshot|ami|unencrypted|replication|versioning|object lock|mfa delete|rds/.test(low)) return "Data Exfiltration";
  if (/termination|deletion|lambda|no iam|no vpc|no instance|no load|no rds|no sns|no sqs/.test(low)) return "Impact & Persistence";
  return "Other";
}

function unwrapRaw(raw: unknown): Record<string, unknown> {
  if (Array.isArray(raw)) return { findings: raw };
  if (!raw || typeof raw !== "object") throw new Error("Report must be a JSON object");
  const obj = raw as Record<string, unknown>;
  if (!("findings" in obj) && !("permission_gaps" in obj)) {
    for (const k of ["report", "data", "result"]) {
      const inner = obj[k];
      if (inner && typeof inner === "object" && ("findings" in inner || "permission_gaps" in inner)) {
        return inner as Record<string, unknown>;
      }
    }
  }
  return obj;
}

function normalizeScanned(sr: unknown): Record<string, string[] | number> {
  const out: Record<string, string[] | number> = {};
  if (!sr || typeof sr !== "object") return out;
  for (const [k, v] of Object.entries(sr as Record<string, unknown>)) {
    if (Array.isArray(v)) {
      out[k] = v.map(asText).filter(Boolean);
    } else if (typeof v === "number") {
      out[k] = v;
    } else if (v && typeof v === "object") {
      const rec = v as Record<string, unknown>;
      if (Array.isArray(rec.items)) out[k] = rec.items.map(asText).filter(Boolean);
      else if (typeof rec.count === "number") out[k] = rec.count;
      else out[k] = Object.keys(rec);
    }
  }
  return out;
}

export function worstSeverity(items: { severity: Severity }[]): Severity {
  for (const s of SEV_ORDER) {
    if (items.some((x) => x.severity === s)) return s;
  }
  return "INFO";
}

export function transformLocalReport(rawInput: unknown, name = ""): ReportData {
  const raw = unwrapRaw(rawInput);
  const rawFindings = Array.isArray(raw.findings) ? raw.findings : [];
  const rawGaps = Array.isArray(raw.permission_gaps) ? raw.permission_gaps : [];

  const c2d: Record<string, string> = {};
  for (const [dom, checks] of Object.entries(DOMAIN_CHECKS)) {
    for (const c of checks) c2d[c] = dom;
  }

  const domains: Record<string, DomainData> = {};
  for (const d of [...DOMAIN_ORDER, "Other"]) {
    domains[d] = {
      domain: d,
      mitre: MITRE[d] || "",
      findings: [],
      gaps: [],
      total: 0,
      counts: {},
      worst: "INFO",
      checksList: [],
    };
  }

  for (const item of rawFindings) {
    if (!item || typeof item !== "object") continue;
    const f = item as Record<string, unknown>;
    const check = asText(f.check ?? f.check_name ?? f.title ?? f.rule) || "(unnamed check)";
    const dom = classifyDomain(check, c2d, false);
    const target = domains[dom] ? dom : "Other";
    domains[target].findings.push({
      check,
      resource: asText(f.resource ?? f.resource_id ?? f.arn ?? f.target),
      severity: normSeverity(f.severity ?? f.sev ?? f.level),
      detail: asText(f.detail ?? f.description ?? f.message ?? f.reason),
      ref: asText(f.recommendation ?? f.ref ?? f.remediation ?? f.fix),
      raw: f,
    });
  }

  for (const item of rawGaps) {
    if (!item || typeof item !== "object") continue;
    const g = item as Record<string, unknown>;
    const check = asText(g.check ?? g.check_name ?? g.title ?? g.rule) || "(permission gap)";
    const dom = classifyDomain(check, c2d, true);
    const target = domains[dom] ? dom : "Defense Evasion";
    domains[target].gaps.push({
      check,
      resource: asText(g.resource ?? g.resource_id ?? g.arn ?? g.target),
      severity: normSeverity(g.severity ?? g.sev),
      detail: asText(g.detail ?? g.description ?? g.message ?? g.reason),
      ref: asText(g.recommendation ?? g.ref ?? g.remediation ?? g.fix),
      raw: g,
    });
  }

  if (!domains.Other.findings.length && !domains.Other.gaps.length) {
    delete domains.Other;
  }

  const flat: FlatRecord[] = [];
  const totals: ReportTotals = {
    total: 0,
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
    gaps: rawGaps.length,
  };

  for (const dn of [...DOMAIN_ORDER, "Other"]) {
    const dom = domains[dn];
    if (!dom) continue;
    const byCheck = new Map<string, CheckGroup>();
    const order: CheckGroup[] = [];

    for (const f of dom.findings) {
      let grp = byCheck.get(f.check);
      if (!grp) {
        const sv = classifyService(f.check, f.resource);
        grp = {
          id: `d:${dn}:c${order.length}`,
          check: f.check,
          count: 0,
          worst: "INFO",
          counts: {},
          samples: [],
          searchText: "",
          findings: [],
          loaded: true,
          sampleDetail: f.detail,
          sampleRec: f.ref,
          svc: sv.name,
          svcIcon: sv.icon,
          svcHeight: sv.h,
        };
        byCheck.set(f.check, grp);
        order.push(grp);
      }
      grp.count++;
      grp.findings.push(f);
      grp.counts[f.severity] = (grp.counts[f.severity] || 0) + 1;
      if (f.resource && !grp.samples.includes(f.resource) && grp.samples.length < 400) {
        grp.samples.push(f.resource);
      }
      dom.counts[f.severity] = (dom.counts[f.severity] || 0) + 1;
      dom.total++;
      totals.total++;
      totals[f.severity]++;
    }

    for (const grp of order) {
      grp.worst = worstSeverity(grp.findings);
      grp.searchText = [
        grp.check,
        grp.svc,
        ...grp.samples,
        ...grp.findings.flatMap((x) => [x.resource, x.detail, x.ref]),
      ]
        .join(" ")
        .toLowerCase();
      grp.findings.forEach((f, fi) => {
        flat.push({
          i: flat.length,
          check: f.check,
          checkId: grp.id,
          findingId: `${grp.id}__f${fi}`,
          domain: dn,
          mitre: MITRE[dn] || "",
          severity: f.severity,
          resource: f.resource,
          detail: f.detail,
          ref: f.ref,
          svc: classifyService(f.check, f.resource).name,
          gap: false,
        });
      });
    }

    dom.checksList = order;
    dom.worst = worstSeverity(dom.findings);

    for (const gp of dom.gaps) {
      flat.push({
        i: flat.length,
        check: gp.check,
        checkId: "",
        domain: dn,
        mitre: MITRE[dn] || "",
        severity: gp.severity,
        resource: gp.resource,
        detail: gp.detail,
        ref: gp.ref,
        svc: classifyService(gp.check, gp.resource).name,
        gap: true,
      });
    }
  }

  const scanned = normalizeScanned(raw.scanned_resources);
  const resCats = Object.entries(scanned).map(([cat, val]) => ({
    cat,
    n: Array.isArray(val) ? val.length : val,
  }));

  const profile = asText(raw.profile ?? raw.account_id ?? raw.account ?? raw.project) || "AWS Account";
  const regions = asText(raw.regions ?? raw.region);

  return {
    project_name: name || profile,
    profile,
    regions,
    generated_at: asText(raw.generated_at),
    domains,
    totals,
    flat,
    scanned_resources: scanned,
    resCats,
    summary: (raw.summary && typeof raw.summary === "object" ? raw.summary : {}) as Record<string, unknown>,
  };
}

export function buildLocalResourceIndex(data: ReportData): {
  rows: ResourceRow[];
  linked: number;
  withFindings: number;
} {
  const byKey = new Map<string, ResourceRow & { checkSet: Set<string>; catSet: Set<string> }>();
  for (const [cat, val] of Object.entries(data.scanned_resources || {})) {
    if (!Array.isArray(val)) continue;
    for (const name of val) {
      const key = name.toLowerCase();
      let entry = byKey.get(key);
      if (!entry) {
        entry = {
          name,
          cat,
          cats: [],
          count: 0,
          worst: "INFO",
          counts: {},
          checks: [],
          checkSet: new Set(),
          catSet: new Set(),
        };
        byKey.set(key, entry);
      }
      entry.catSet.add(cat);
    }
  }

  let linked = 0;
  for (const f of data.flat || []) {
    if (f.gap || !f.resource || f.resource.toLowerCase() === "account") continue;
    const key = f.resource.toLowerCase();
    let entry = byKey.get(key);
    if (!entry) {
      entry = {
        name: f.resource,
        cat: "",
        cats: [],
        count: 0,
        worst: "INFO",
        counts: {},
        checks: [],
        checkSet: new Set(),
        catSet: new Set(),
      };
      byKey.set(key, entry);
    } else if (entry.catSet.size > 0) {
      linked++;
    }
    entry.count++;
    entry.checkSet.add(f.check);
    entry.counts![f.severity] = (entry.counts![f.severity] || 0) + 1;
  }

  const rows: ResourceRow[] = [];
  for (const entry of byKey.values()) {
    entry.cats = Array.from(entry.catSet).sort();
    entry.cat = entry.cats[0] || "";
    entry.checks = Array.from(entry.checkSet).sort();
    for (const s of SEV_ORDER) {
      if (entry.counts?.[s]) {
        entry.worst = s;
        break;
      }
    }
    rows.push(entry);
  }
  rows.sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
  return {
    rows,
    linked,
    withFindings: rows.filter((r) => r.count > 0).length,
  };
}

// Transform /api/meta JSON into the unified ReportData shape
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function metaToReportData(m: any): ReportData {
  const domains: Record<string, DomainData> = {};
  for (const d of m.domains || []) {
    const checksList: CheckGroup[] = (d.checks || []).map((c: any) => {
      const sv = classifyService(c.check, c.samples?.[0] || "");
      return {
        id: c.id,
        check: c.check,
        count: c.count,
        worst: c.worst || "INFO",
        counts: c.counts || {},
        samples: c.samples || [],
        searchText: c.searchText || "",
        findings: [],
        loaded: false,
        sampleDetail: c.sampleDetail || "",
        sampleRec: c.sampleRec || "",
        svc: c.svc || sv.name,
        svcIcon: sv.icon,
        svcHeight: sv.h,
      };
    });
    domains[d.domain] = {
      domain: d.domain,
      mitre: d.mitre || MITRE[d.domain] || "",
      findings: [],
      gaps: (d.gapList || []).map((x: any) => ({
        check: x.check,
        resource: x.resource,
        severity: x.severity,
        detail: x.detail,
        ref: x.ref,
      })),
      total: d.findings || 0,
      counts: d.counts || {},
      worst: d.worst || "INFO",
      checksList,
    };
  }
  const scanned: Record<string, number> = {};
  for (const sr of m.scanned_resources || []) {
    scanned[sr.cat] = sr.n;
  }
  return {
    project_id: m.project_id || "",
    project_name: m.project_name || "",
    profile: m.profile || "AWS Account",
    regions: m.regions || "",
    generated_at: m.generated_at || "",
    domains,
    totals: m.totals,
    flat: null,
    scanned_resources: scanned,
    resCats: m.scanned_resources || [],
    summary: m.summary || {},
    findings_linked: m.findings_linked,
    resource_total: m.resource_total,
  };
}
