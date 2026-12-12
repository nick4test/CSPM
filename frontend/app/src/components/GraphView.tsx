import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import cytoscape from "cytoscape";
import fcose from "cytoscape-fcose";
import {
  Search,
  Play,
  Crosshair,
  X,
  Flame,
  Maximize2,
  Expand,
  Shrink,
  GitBranch,
  BookmarkPlus,
  ZoomIn,
  ZoomOut,
  Upload,
  Filter,
  Server,
  Terminal,
} from "lucide-react";
import type {
  CheckGroup,
  FindingItem,
  FlatRecord,
  InspectTarget,
  ProjectInfo,
  ReportData,
  ResourceRow,
  Severity,
} from "../types";
import {
  classifyService,
  CROSS_PATHS,
  DOMAIN_ORDER,
  MAIN_CHAIN,
  MITRE,
  PHASE_COLORS,
  QSEED,
  SEV_COLORS,
  SEV_ORDER,
} from "../lib/constants";
import { SVG_ICONS } from "../lib/serviceIcons";
import { apiFetch } from "../lib/api";
import { evalQuery, parseQuery, summarizeHits } from "../lib/qengine";
import { buildLocalResourceIndex } from "../lib/reportParser";
import { NodeInspector } from "./NodeInspector";

cytoscape.use(fcose);

type LayoutKind = "fcose" | "breadthfirst" | "concentric";

export interface JumpRequest {
  seq: number;
  domain?: string;
  checkId?: string;
  findingId?: string;
  query?: string;
}

interface Props {
  data: ReportData | null;
  apiMode: boolean;
  dark: boolean;
  projects: ProjectInfo[];
  jumpRequest: JumpRequest | null;
  onSelectServerProject: (id: string) => void;
  onOpenUpload: (file?: File) => void;
  onToast: (msg: string) => void;
}

const QSTORAGE_KEY = "cde.queries.v1";

function loadSavedQueries(): { n: string; q: string }[] {
  try {
    const raw = JSON.parse(localStorage.getItem(QSTORAGE_KEY) || "null");
    if (Array.isArray(raw) && raw.length) return raw;
  } catch {
    // ignore
  }
  return QSEED;
}

function sevBump(s: string) {
  return ({ CRITICAL: 14, HIGH: 9, MEDIUM: 5, LOW: 2, INFO: 0 } as Record<string, number>)[s] ?? 0;
}

function estTextW(s: unknown, px: number) {
  return String(s ?? "").length * px * 0.6;
}

export const GraphView: React.FC<Props> = ({
  data,
  apiMode,
  dark,
  projects,
  jumpRequest,
  onSelectServerProject,
  onOpenUpload,
  onToast,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const checkCacheRef = useRef<Map<string, FindingItem[]>>(new Map());
  const pendingRef = useRef<Map<string, Promise<FindingItem[]>>>(new Map());

  const [sbTab, setSbTab] = useState<"query" | "filters" | "resources">("query");
  const [inspectTarget, setInspectTarget] = useState<InspectTarget | null>(null);
  const [expandedChecks, setExpandedChecks] = useState<Set<string>>(new Set());
  const [loadingChecks, setLoadingChecks] = useState<Set<string>>(new Set());

  const [showHot, setShowHot] = useState(false);
  const [layoutKind, setLayoutKind] = useState<LayoutKind>("fcose");
  const [sevFilter, setSevFilter] = useState<Set<Severity>>(new Set(SEV_ORDER));
  const [phaseFilter, setPhaseFilter] = useState<Set<string>>(new Set(DOMAIN_ORDER));
  const [renderedFindings, setRenderedFindings] = useState(0);

  // Query state
  const [qText, setQText] = useState("sev:critical");
  const [qErr, setQErr] = useState("");
  const [qHits, setQHits] = useState<FlatRecord[]>([]);
  const [qTotal, setQTotal] = useState(0);
  const [qMs, setQMs] = useState(0);
  const [qCheckIds, setQCheckIds] = useState<string[]>([]);
  const [qFindingIds, setQFindingIds] = useState<string[]>([]);
  const [qSummary, setQSummary] = useState<{
    hits: number;
    sev: Record<string, number>;
    checks: number;
    gaps: number;
  } | null>(null);
  const [savedQueries, setSavedQueries] = useState(loadSavedQueries);

  // Resource browser state
  const [rQuery, setRQuery] = useState("");
  const [rCat, setRCat] = useState("");
  const [rOnly, setROnly] = useState(false);
  const [apiResources, setApiResources] = useState<{
    rows: ResourceRow[];
    total: number;
    indexTotal: number;
    withFindings: number;
    linked: number;
  }>({ rows: [], total: 0, indexTotal: 0, withFindings: 0, linked: 0 });

  const localRes = useMemo(() => {
    if (!data || apiMode) return { rows: [], linked: 0, withFindings: 0 };
    return buildLocalResourceIndex(data);
  }, [data, apiMode]);

  const filteredLocalResources = useMemo(() => {
    if (apiMode) return [];
    const ql = rQuery.trim().toLowerCase();
    return localRes.rows.filter((r) => {
      if (rCat && !r.cats.includes(rCat)) return false;
      if (rOnly && r.count === 0) return false;
      if (ql && !r.name.toLowerCase().includes(ql)) return false;
      return true;
    });
  }, [apiMode, localRes, rQuery, rCat, rOnly]);

  // Load API resources when resource tab or filter changes
  useEffect(() => {
    if (!apiMode || !data) return;
    let alive = true;
    const t = setTimeout(() => {
      apiFetch<{
        rows: ResourceRow[];
        total: number;
        index_total: number;
        with_findings: number;
        linked: number;
      }>("/resources", {
        params: {
          project: data.project_id,
          q: rQuery.trim(),
          cat: rCat,
          only: rOnly ? "1" : "",
          limit: 150,
          offset: 0,
        },
      })
        .then((r) => {
          if (!alive) return;
          setApiResources({
            rows: r.rows,
            total: r.total,
            indexTotal: r.index_total,
            withFindings: r.with_findings,
            linked: r.linked,
          });
        })
        .catch(() => {});
    }, 150);
    return () => { alive = false; clearTimeout(t); };
  }, [apiMode, data, rQuery, rCat, rOnly]);

  const findCheckGroup = useCallback(
    (id: string): CheckGroup | undefined => {
      if (!data) return undefined;
      for (const d of Object.values(data.domains)) {
        const hit = d.checksList.find((c) => c.id === id);
        if (hit) return hit;
      }
      return undefined;
    },
    [data]
  );

  const loadCheck = useCallback(
    async (checkId: string): Promise<FindingItem[]> => {
      if (!apiMode) {
        return findCheckGroup(checkId)?.findings || [];
      }
      const cached = checkCacheRef.current.get(checkId);
      if (cached) return cached;
      const inflight = pendingRef.current.get(checkId);
      if (inflight) return inflight;

      setLoadingChecks((prev) => new Set(prev).add(checkId));
      const p = apiFetch<{ findings: FindingItem[] }>("/checks", {
        params: { id: checkId, project: data?.project_id },
      })
        .then((r) => {
          checkCacheRef.current.set(checkId, r.findings);
          const grp = findCheckGroup(checkId);
          if (grp) {
            grp.findings = r.findings;
            grp.loaded = true;
          }
          const cy = cyRef.current;
          const cn = cy?.getElementById(checkId);
          if (cn && cn.length) {
            cn.data({ loaded: true, findings: r.findings });
          }
          return r.findings;
        })
        .finally(() => {
          pendingRef.current.delete(checkId);
          setLoadingChecks((prev) => {
            const next = new Set(prev);
            next.delete(checkId);
            return next;
          });
        });

      pendingRef.current.set(checkId, p);
      return p;
    },
    [apiMode, data?.project_id, findCheckGroup]
  );

  const runCyLayout = useCallback(
    (kind: LayoutKind, first = false) => {
      const cy = cyRef.current;
      if (!cy) return;
      const count = cy.nodes().length;
      const big = count > 1000;
      let opts: cytoscape.LayoutOptions;
      if (kind === "fcose") {
        opts = {
          name: "fcose",
          quality: count > 700 ? "draft" : "default",
          randomize: first,
          animate: !big,
          animationDuration: big ? 0 : 650,
          fit: true,
          padding: 45,
          nodeSeparation: big ? 40 : 85,
          gravity: 0.55,
          numIter: big ? 450 : 2000,
          idealEdgeLength: () => 110,
          nodeRepulsion: () => 6500,
        } as cytoscape.LayoutOptions;
      } else if (kind === "concentric") {
        opts = {
          name: "concentric",
          animate: !big,
          animationDuration: big ? 0 : 600,
          minNodeSpacing: big ? 12 : 65,
          padding: 50,
        } as cytoscape.LayoutOptions;
      } else {
        opts = {
          name: "breadthfirst",
          roots: ["attacker"],
          directed: true,
          spacingFactor: 1.5,
          animate: !big,
          animationDuration: big ? 0 : 600,
          padding: 50,
        } as cytoscape.LayoutOptions;
      }
      cy.layout(opts).run();
    },
    []
  );

  const buildCyStyle = useCallback(
    (isDark: boolean): cytoscape.StylesheetStyle[] => [
      {
        selector: "node",
        style: {
          "font-family": '"IBM Plex Mono", "JetBrains Mono", SF Mono, Consolas, monospace',
          "font-size": 8,
          "text-wrap": "wrap",
          "text-max-width": "140px",
          color: isDark ? "#ededed" : "#171717",
          shape: "round-rectangle",
          width: "data(w)",
          height: "data(h)",
          "background-color": isDark ? "#19191b" : "#ffffff",
          "border-width": 1.5,
          "border-color": isDark ? "#333338" : "#d4d4d8",
          "transition-property": "border-color, border-width, opacity",
          "transition-duration": 150,
        },
      },
      {
        selector: "node.attacker",
        style: {
          "background-color": "#e5484d",
          "border-width": 2,
          "border-color": "#f26d71",
          label: "data(label)",
          "font-size": 11,
          "font-weight": 600,
          color: "#ffffff",
          "text-valign": "center",
        },
      },
      {
        selector: "node.acct",
        style: {
          "background-color": isDark ? "#1a1f2b" : "#eef4fc",
          "border-width": 1.75,
          "border-color": isDark ? "#4b83d6" : "#2563eb",
          label: "data(label)",
          "font-size": 10,
          "font-weight": 500,
          color: isDark ? "#ededed" : "#171717",
          "text-valign": "center",
        },
      },
      {
        selector: "node.domain",
        style: {
          "background-color": isDark ? "#232325" : "#f4f4f5",
          "border-width": 2,
          label: "data(label)",
          "font-size": 10,
          "font-weight": 600,
          color: isDark ? "#ededed" : "#171717",
          "text-valign": "center",
        },
      },
      {
        selector: "node.check",
        style: {
          "background-color": isDark ? "#19191b" : "#ffffff",
          "border-width": 1.5,
          label: "data(label)",
          "font-size": 7.5,
          color: isDark ? "#a1a1a6" : "#525252",
          "text-valign": "bottom",
          "text-margin-y": 4,
        },
      },
      {
        selector: "node.finding",
        style: {
          label: "data(label)",
          "font-size": 6.5,
          color: isDark ? "#85858b" : "#525252",
          "text-max-width": "125px",
          "text-valign": "bottom",
          "text-margin-y": 3,
        },
      },
      {
        selector: "node[?svci]",
        style: {
          "background-image": "data(svci)",
          "background-fit": "none",
          "background-width": "data(iw)",
          "background-height": "data(iw)",
          "background-position-x": "50%",
          "background-position-y": "50%",
          "background-clip": "node",
        },
      },
      { selector: "node.CRITICAL", style: { "border-color": SEV_COLORS.CRITICAL } },
      { selector: "node.HIGH", style: { "border-color": SEV_COLORS.HIGH } },
      { selector: "node.MEDIUM", style: { "border-color": SEV_COLORS.MEDIUM } },
      { selector: "node.LOW", style: { "border-color": SEV_COLORS.LOW } },
      { selector: "node.INFO", style: { "border-color": SEV_COLORS.INFO } },
      { selector: "node.dim", style: { opacity: 0.14 } },
      { selector: "node.hotdim", style: { opacity: 0.14 } },
      {
        selector: "node.match",
        style: { "border-color": isDark ? "#4b83d6" : "#2563eb", "border-width": 3, "border-style": "dashed" },
      },
      { selector: "node.hot", style: { "border-width": 4 } },
      {
        selector: "node:selected",
        style: { "border-width": 3, "border-color": isDark ? "#4b83d6" : "#2563eb" },
      },
      {
        selector: "edge",
        style: {
          width: 1.2,
          "line-color": isDark ? "#2e2e32" : "#d4d4d8",
          "curve-style": "bezier",
          "target-arrow-shape": "triangle",
          "arrow-scale": 0.7,
          "target-arrow-color": isDark ? "#2e2e32" : "#d4d4d8",
        },
      },
      {
        selector: "edge[kind='root']",
        style: { width: 2.25, "line-color": "#e5484d", "target-arrow-color": "#e5484d" },
      },
      {
        selector: "edge[kind='acctDomain']",
        style: {
          width: "mapData(weight,0,100,1,3.2)",
          "line-color": isDark ? "#4b83d6" : "#2563eb",
          "target-arrow-color": isDark ? "#4b83d6" : "#2563eb",
          opacity: 0.32,
        },
      },
      {
        selector: "edge[kind='attackPath']",
        style: {
          width: 2.5,
          "line-color": "#e5484d",
          "target-arrow-color": "#e5484d",
          "arrow-scale": 1,
        },
      },
      {
        selector: "edge[kind='crossPath']",
        style: {
          width: 1.75,
          "line-color": "#e07c24",
          "target-arrow-color": "#e07c24",
          "line-style": "dashed",
          opacity: 0.8,
        },
      },
      {
        selector: "edge.dim, edge.hotdim",
        style: { opacity: 0.07 },
      },
      {
        selector: "edge.hot",
        style: { width: 2.5, "line-color": "#e5484d", "target-arrow-color": "#e5484d", opacity: 1 },
      },
    ],
    []
  );

  // Sync Cytoscape theme when dark mode toggles
  useEffect(() => {
    if (cyRef.current) {
      cyRef.current.style(buildCyStyle(dark));
    }
  }, [dark, buildCyStyle]);

  const addFindingNodes = useCallback(
    (checkId: string, findings: FindingItem[]) => {
      const cy = cyRef.current;
      if (!cy) return;
      const cn = cy.getElementById(checkId);
      if (!cn.length) return;
      const dom = cn.data("domain") as string;
      const els: cytoscape.ElementDefinition[] = [];
      findings.slice(0, 5000).forEach((f, i) => {
        const fid = `${checkId}__f${i}`;
        if (cy.getElementById(fid).length) return;
        const sv = classifyService(f.check, f.resource || "");
        const fs = Math.max(20, sv.h - 10 + Math.round(sevBump(f.severity) * 0.6));
        const lbl = f.resource && f.resource !== "-" ? f.resource : f.check;
        const fw = Math.max(fs, Math.min(130, estTextW(lbl, 6.5)) + 6);
        const fh = fs + 20;
        const svci = sv.icon && SVG_ICONS[sv.icon] ? SVG_ICONS[sv.icon] : "";
        els.push({
          data: {
            id: fid,
            parentCheck: checkId,
            label: lbl,
            kind: "finding",
            domain: dom,
            severity: f.severity,
            check: f.check,
            resource: f.resource,
            detail: f.detail,
            ref: f.ref,
            raw: f.raw,
            svc: sv.name,
            ...(svci ? { svci } : {}),
            w: fw,
            h: fh,
            iw: fs,
          },
          classes: `finding ${f.severity}`,
        });
        els.push({
          data: { source: checkId, target: fid, kind: "cf" },
        });
      });
      if (els.length) cy.add(els);
      setExpandedChecks((prev) => new Set(prev).add(checkId));
      setRenderedFindings(cy.nodes("[kind='finding']").length);
    },
    []
  );

  const collapseCheck = useCallback((checkId: string) => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.nodes(`[parentCheck='${checkId}']`).remove();
    setExpandedChecks((prev) => {
      const next = new Set(prev);
      next.delete(checkId);
      return next;
    });
    setRenderedFindings(cy.nodes("[kind='finding']").length);
  }, []);

  const toggleCheckRef = useRef<(id: string) => void>(() => {});
  const toggleCheck = useCallback(
    async (checkId: string) => {
      if (expandedChecks.has(checkId)) {
        collapseCheck(checkId);
        runCyLayout(layoutKind);
        return;
      }
      try {
        const rows = await loadCheck(checkId);
        addFindingNodes(checkId, rows);
        runCyLayout(layoutKind);
      } catch {
        onToast("Failed to load findings for this check");
      }
    },
    [expandedChecks, collapseCheck, loadCheck, addFindingNodes, runCyLayout, layoutKind, onToast]
  );
  toggleCheckRef.current = toggleCheck;

  // Initialize / rebuild Cytoscape when `data` changes
  useEffect(() => {
    checkCacheRef.current.clear();
    pendingRef.current.clear();
    setExpandedChecks(new Set());
    setRenderedFindings(0);
    setInspectTarget(null);

    if (!data || !containerRef.current) {
      cyRef.current?.destroy();
      cyRef.current = null;
      return;
    }

    setSevFilter(new Set(SEV_ORDER));
    setPhaseFilter(new Set(Object.keys(data.domains)));

    const els: cytoscape.ElementDefinition[] = [
      { data: { id: "attacker", label: "ATTACKER", kind: "attacker", w: 130, h: 46 }, classes: "attacker" },
      {
        data: {
          id: "acct",
          label: `${data.profile || "AWS Account"}${data.regions ? `\n${data.regions}` : ""}`,
          kind: "acct",
          w: 220,
          h: 54,
        },
        classes: "acct",
      },
      { data: { source: "attacker", target: "acct", kind: "root" } },
    ];

    for (const dn of [...DOMAIN_ORDER, "Other"]) {
      const d = data.domains[dn];
      if (!d) continue;
      const domId = `d:${dn}`;
      els.push({
        data: {
          id: domId,
          label: `${dn}\n${d.total}`,
          kind: "domain",
          domain: dn,
          wor: d.worst,
          total: d.total,
          counts: d.counts,
          weight: Math.min(d.total, 100),
          w: Math.min(240, 120 + Math.min(d.total, 120)),
          h: 48,
        },
        classes: `domain ${d.worst}`,
      });
      els.push({
        data: { source: "acct", target: domId, kind: "acctDomain", weight: Math.min(d.total, 100) },
      });

      for (const g of d.checksList) {
        const bump = sevBump(g.worst);
        const ch = g.svcHeight + bump + 6;
        const cw = Math.max(ch, Math.min(156, Math.max(estTextW(g.check, 7.5), estTextW(g.count, 7.5)) + 10));
        const svci = g.svcIcon && SVG_ICONS[g.svcIcon] ? SVG_ICONS[g.svcIcon] : "";
        els.push({
          data: {
            id: g.id,
            label: `${g.check}\n${g.count}`,
            kind: "check",
            domain: dn,
            check: g.check,
            count: g.count,
            wor: g.worst,
            counts: g.counts,
            svc: g.svc,
            ...(svci ? { svci } : {}),
            w: cw,
            h: ch,
            iw: Math.min(cw, ch),
          },
          classes: `check ${g.worst}`,
        });
        els.push({ data: { source: domId, target: g.id, kind: "dc" } });
      }
    }

    if (data.domains["Initial Access"]) {
      els.push({ data: { source: "attacker", target: "d:Initial Access", kind: "attackPath" } });
    }
    for (const [s, t] of MAIN_CHAIN) {
      if (data.domains[s] && data.domains[t]) {
        els.push({ data: { source: `d:${s}`, target: `d:${t}`, kind: "attackPath" } });
      }
    }
    for (const [s, t] of CROSS_PATHS) {
      if (data.domains[s] && data.domains[t]) {
        els.push({ data: { source: `d:${s}`, target: `d:${t}`, kind: "crossPath" } });
      }
    }

    cyRef.current?.destroy();
    const cy = cytoscape({
      container: containerRef.current,
      elements: els,
      minZoom: 0.03,
      maxZoom: 4,
      motionBlur: true,
      textureOnViewport: true,
      hideEdgesOnViewport: true,
      style: buildCyStyle(dark),
    });
    cyRef.current = cy;

    cy.on("tap", "node", (e) => {
      const nd = e.target;
      const d = nd.data();
      if (d.kind === "attacker") setInspectTarget({ kind: "attacker" });
      else if (d.kind === "acct") setInspectTarget({ kind: "acct" });
      else if (d.kind === "domain") setInspectTarget({ kind: "domain", domain: d.domain });
      else if (d.kind === "check") setInspectTarget({ kind: "check", id: d.id, domain: d.domain, check: d.check });
      else {
        setInspectTarget({
          kind: "finding",
          id: d.id,
          domain: d.domain,
          check: d.check,
          resource: d.resource,
          severity: d.severity,
          detail: d.detail,
          ref: d.ref,
          svc: d.svc,
          raw: d.raw,
        });
      }
    });

    cy.on("tap", (e) => {
      if (e.target === cy) setInspectTarget(null);
    });

    cy.on("dbltap", "node.check", (e) => {
      toggleCheckRef.current(e.target.id());
    });

    const ro = new ResizeObserver(() => {
      cy.resize();
    });
    ro.observe(containerRef.current);

    runCyLayout(layoutKind, true);

    return () => {
      ro.disconnect();
      cy.destroy();
      cyRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data]);

  // Apply visibility filters & hot mode
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;

    cy.nodes("[kind='domain']").forEach((n) => {
      n.style("display", phaseFilter.has(n.data("domain")) ? "element" : "none");
    });

    cy.nodes("[kind='check']").forEach((n) => {
      const d = n.data();
      const counts = (d.counts || {}) as Record<string, number>;
      const sevOk = SEV_ORDER.some((s) => sevFilter.has(s) && (counts[s] || 0) > 0);
      n.style("display", phaseFilter.has(d.domain) && sevOk ? "element" : "none");
    });

    cy.nodes("[kind='finding']").forEach((n) => {
      const d = n.data();
      const parent = cy.getElementById(d.parentCheck);
      n.style("display", parent.length && parent.visible() && sevFilter.has(d.severity) ? "element" : "none");
    });

    cy.edges().forEach((e) => {
      if (e.data("kind") === "root") {
        e.style("display", "element");
        return;
      }
      e.style("display", e.source().visible() && e.target().visible() ? "element" : "none");
    });

    cy.nodes().removeClass("hot hotdim");
    cy.edges().removeClass("hot hotdim");
    if (showHot) {
      const isHotNode = (n: cytoscape.NodeSingular) => {
        const k = n.data("kind");
        if (k === "check") return n.data("wor") === "CRITICAL" || n.data("wor") === "HIGH";
        if (k === "finding") return n.data("severity") === "CRITICAL" || n.data("severity") === "HIGH";
        return true;
      };
      cy.nodes("[kind='check'], [kind='finding']").forEach((n) => {
        n.addClass(isHotNode(n) ? "hot" : "hotdim");
      });
      cy.edges().forEach((e) => {
        const k = e.data("kind");
        const hot =
          k === "root" || k === "attackPath" || k === "crossPath" || k === "acctDomain" ||
          (isHotNode(e.source()) && isHotNode(e.target()));
        e.addClass(hot ? "hot" : "hotdim");
      });
    }
  }, [sevFilter, phaseFilter, showHot]);

  const jumpNode = useCallback(
    async (nodeId: string, expandParent = false) => {
      const cy = cyRef.current;
      if (!cy) return;
      let nd = cy.getElementById(nodeId);
      if (!nd.length && expandParent && nodeId.includes("__f")) {
        const cid = nodeId.split("__f")[0];
        const rows = await loadCheck(cid);
        addFindingNodes(cid, rows);
        runCyLayout(layoutKind);
        nd = cy.getElementById(nodeId);
      }
      if (!nd.length) return;
      nd.select();
      nd.emit("tap");
      cy.animate({ center: { eles: nd }, zoom: Math.max(cy.zoom(), 0.9) }, { duration: 350 });
    },
    [loadCheck, addFindingNodes, runCyLayout, layoutKind]
  );

  // Handle cross-view jump requests
  useEffect(() => {
    if (!jumpRequest || !data) return;
    if (jumpRequest.query) {
      setQText(jumpRequest.query);
      setSbTab("query");
      return;
    }
    if (jumpRequest.checkId) {
      if (jumpRequest.findingId) {
        jumpNode(jumpRequest.findingId, true);
      } else {
        jumpNode(jumpRequest.checkId);
      }
      return;
    }
    if (jumpRequest.domain) {
      jumpNode(`d:${jumpRequest.domain}`);
    }
  }, [jumpRequest, data, jumpNode]);

  const runQuery = useCallback(
    async (expr?: string) => {
      const q = (expr !== undefined ? expr : qText).trim();
      setQErr("");
      if (!data || !q) {
        setQHits([]);
        setQTotal(0);
        setQSummary(null);
        setQCheckIds([]);
        setQFindingIds([]);
        return;
      }
      let ast;
      try {
        ast = parseQuery(q);
      } catch (e) {
        setQErr(e instanceof Error ? e.message : "Invalid query");
        return;
      }
      if (!ast) return;

      if (!apiMode && data.flat) {
        const t0 = performance.now();
        const hits = data.flat.filter((r) => evalQuery(ast, r));
        setQHits(hits.slice(0, 150));
        setQTotal(hits.length);
        setQMs(Math.round(performance.now() - t0));
        setQSummary(summarizeHits(hits));
        setQCheckIds(Array.from(new Set(hits.map((h) => h.checkId).filter(Boolean))));
        setQFindingIds(hits.slice(0, 400).map((h) => h.findingId || "").filter(Boolean));
        return;
      }

      try {
        const res = await apiFetch<{
          error?: string;
          rows: FlatRecord[];
          total: number;
          ms: number;
          summary: { hits: number; sev: Record<string, number>; checks: number; gaps: number };
          checkIds: string[];
          findingIds: string[];
        }>("/query", { json: { q, limit: 200, project: data.project_id || "" } });
        if (res.error) {
          setQErr(res.error);
          return;
        }
        setQHits(res.rows);
        setQTotal(res.total);
        setQMs(res.ms);
        setQSummary(res.summary);
        setQCheckIds(res.checkIds || []);
        setQFindingIds(res.findingIds || []);
      } catch (e) {
        setQErr(e instanceof Error ? e.message : "Query error");
      }
    },
    [qText, data, apiMode]
  );

  // Auto-run seeded query on new data
  useEffect(() => {
    if (data && qText.trim()) runQuery(qText);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data]);

  const highlightHits = async () => {
    const cy = cyRef.current;
    if (!cy || !qCheckIds.length) return;
    const cSet = new Set(qCheckIds);
    const fSet = new Set(qFindingIds);

    for (const cid of qCheckIds.slice(0, 25)) {
      if (!expandedChecks.has(cid)) {
        const rows = await loadCheck(cid);
        addFindingNodes(cid, rows);
      }
    }
    cy.nodes().removeClass("match dim");
    cy.nodes("[kind='check']").forEach((n) => {
      if (cSet.has(n.id())) n.addClass("match");
      else n.addClass("dim");
    });
    cy.nodes("[kind='finding']").forEach((n) => {
      if (fSet.has(n.id())) n.addClass("match");
      else n.addClass("dim");
    });
    const matchedFindings = cy.nodes("[kind='finding'].match");
    if (matchedFindings.length) {
      cy.fit(matchedFindings, 50);
    } else {
      const chks = cy.nodes("[kind='check'].match");
      if (chks.length) cy.fit(chks, 60);
    }
  };

  const clearQuery = () => {
    setQText("");
    setQErr("");
    setQHits([]);
    setQTotal(0);
    setQSummary(null);
    setQCheckIds([]);
    setQFindingIds([]);
    cyRef.current?.nodes().removeClass("match dim");
  };

  const expandAll = async () => {
    const cy = cyRef.current;
    if (!cy) return;
    if (expandedChecks.size > 0) {
      Array.from(expandedChecks).forEach(collapseCheck);
      runCyLayout(layoutKind);
      return;
    }
    const cns = cy.nodes("[kind='check']").map((n) => n.id());
    for (let i = 0; i < cns.length; i += 8) {
      const batch = cns.slice(i, i + 8);
      const results = await Promise.all(batch.map((id) => loadCheck(id).catch(() => [])));
      cy.batch(() => {
        batch.forEach((id, idx) => addFindingNodes(id, results[idx]));
      });
    }
    runCyLayout(layoutKind);
  };

  const saveCurrentQuery = () => {
    const q = qText.trim();
    if (!q) return;
    const name = prompt("Name this saved query:", q.slice(0, 32));
    if (!name?.trim()) return;
    const next = savedQueries.filter((x) => x.n !== name.trim());
    next.push({ n: name.trim(), q });
    setSavedQueries(next);
    localStorage.setItem(QSTORAGE_KEY, JSON.stringify(next));
  };

  if (!data) {
    return (
      <div className="flex flex-1 items-center justify-center p-8">
        <div
          onDragOver={(e) => e.preventDefault()}
          onDrop={(e) => {
            e.preventDefault();
            if (e.dataTransfer.files?.[0]) onOpenUpload(e.dataTransfer.files[0]);
          }}
          className="max-w-lg w-full rounded-2xl border border-dashed border-[var(--border-strong)] bg-[var(--bg-card)] p-8 text-center ui-card-shadow animate-ui-enter"
        >
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-raised)] text-[var(--text-secondary)]">
            <Upload className="h-5 w-5" strokeWidth={1.5} />
          </div>
          <h2 className="text-lg font-medium text-[var(--text-primary)]">
            Load an AWS audit JSON report
          </h2>
          <p className="mt-1.5 text-xs text-[var(--text-secondary)] leading-relaxed">
            Drop a report here to map findings across MITRE ATT&amp;CK phases with interactive CLI validation steps.
          </p>
          <div className="mt-5 flex justify-center">
            <button
              type="button"
              onClick={() => onOpenUpload()}
              className="h-9 rounded-lg bg-[var(--btn-primary-bg)] px-4 text-[13px] font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] ui-transition cursor-pointer"
            >
              Upload project JSON
            </button>
          </div>
          {projects.length > 0 && (
            <div className="mt-6 pt-5 border-t border-[var(--border-hairline)]">
              <div className="text-xs font-medium text-[var(--text-muted)] mb-2.5">
                Saved projects
              </div>
              <div className="flex flex-wrap justify-center gap-2">
                {projects.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => onSelectServerProject(p.id)}
                    className="h-8 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-3 text-xs font-medium text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] ui-transition tabular-nums cursor-pointer"
                  >
                    {p.name || p.id} ({p.findings || 0})
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }

  const resRows = apiMode ? apiResources.rows : filteredLocalResources.slice(0, 150);
  const resCats = data.resCats.map((c) => c.cat);
  const pct = data.totals.total ? Math.round((100 * renderedFindings) / data.totals.total) : 100;

  return (
    <div className="flex flex-1 overflow-hidden">
      {/* Left Sidebar (280px) */}
      <aside className="flex w-72 shrink-0 flex-col border-r border-[var(--border-hairline)] bg-[var(--bg-deep)]">
        <div className="grid grid-cols-3 border-b border-[var(--border-hairline)] p-2 gap-1">
          {[
            { id: "query" as const, label: "Query", icon: <Terminal className="h-3.5 w-3.5" strokeWidth={1.5} /> },
            { id: "filters" as const, label: "Filters", icon: <Filter className="h-3.5 w-3.5" strokeWidth={1.5} /> },
            { id: "resources" as const, label: "Resources", icon: <Server className="h-3.5 w-3.5" strokeWidth={1.5} /> },
          ].map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSbTab(t.id)}
              className={`flex h-8 items-center justify-center gap-1.5 rounded-lg text-xs font-medium ui-transition cursor-pointer ${
                sbTab === t.id
                  ? "bg-[var(--bg-raised)] text-[var(--text-primary)] border border-[var(--border-hairline)] ui-active-highlight"
                  : "text-[var(--text-muted)] hover:text-[var(--text-primary)] border border-transparent"
              }`}
            >
              {t.icon} {t.label}
            </button>
          ))}
        </div>

        {/* Query Pane */}
        {sbTab === "query" && (
          <div className="flex flex-1 flex-col overflow-hidden p-4 space-y-3">
            <textarea
              value={qText}
              onChange={(e) => setQText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
                  e.preventDefault();
                  runQuery();
                }
              }}
              spellCheck={false}
              placeholder='sev:critical,high dom:"initial access"'
              className="w-full h-18 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-page)] p-2.5 font-mono text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none ui-transition"
            />
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() => runQuery()}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[var(--btn-primary-bg)] px-2.5 text-xs font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] ui-transition cursor-pointer"
              >
                <Play className="h-3.5 w-3.5" strokeWidth={1.5} /> Run
              </button>
              <button
                type="button"
                onClick={highlightHits}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-card)] px-2.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
              >
                <Crosshair className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.5} /> Highlight
              </button>
              <button
                type="button"
                onClick={clearQuery}
                className="inline-flex h-8 items-center gap-1 rounded-lg border border-[var(--border-hairline)] px-2.5 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-raised)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
              >
                <X className="h-3.5 w-3.5" strokeWidth={1.5} /> Clear
              </button>
              <button
                type="button"
                onClick={saveCurrentQuery}
                title="Save query"
                aria-label="Save query"
                className="ml-auto inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border-hairline)] text-[var(--text-muted)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
              >
                <BookmarkPlus className="h-4 w-4" strokeWidth={1.5} />
              </button>
            </div>

            {qErr && (
              <div className="rounded-lg border border-[var(--negative)]/30 bg-[var(--negative)]/10 px-2.5 py-1.5 text-xs text-[var(--negative)]">
                {qErr}
              </div>
            )}

            <div className="flex flex-wrap gap-1.5">
              {savedQueries.map((s) => (
                <button
                  key={s.n}
                  type="button"
                  onClick={() => { setQText(s.q); runQuery(s.q); }}
                  className="rounded-md border border-[var(--border-hairline)] bg-[var(--bg-card)] px-2 py-1 text-[11px] font-normal text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
                >
                  {s.n}
                </button>
              ))}
            </div>

            {qSummary && (
              <div className="flex items-center justify-between rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] px-3 py-2 text-xs text-[var(--text-secondary)] tabular-nums">
                <span>
                  <span className="font-mono font-medium text-[var(--text-primary)]">{qTotal}</span> hits · {qSummary.checks} checks
                </span>
                <span className="font-mono text-[var(--text-muted)]">{qMs}ms</span>
              </div>
            )}

            <div className="flex-1 overflow-y-auto space-y-1.5 pr-1">
              {qHits.map((h, idx) => (
                <button
                  key={`${h.i}-${idx}`}
                  type="button"
                  onClick={() => {
                    if (h.findingId) jumpNode(h.findingId, true);
                    else if (h.checkId) jumpNode(h.checkId);
                  }}
                  className="flex w-full items-start gap-2.5 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] px-2.5 py-2 text-left hover:border-[var(--border-strong)] hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
                >
                  <span
                    className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full"
                    style={{ backgroundColor: SEV_COLORS[h.severity] || SEV_COLORS.INFO }}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-xs font-medium text-[var(--text-primary)]">
                      {h.check}
                    </div>
                    <div className="truncate font-mono text-[11px] text-[var(--text-muted)]">
                      {h.resource || "—"}
                    </div>
                  </div>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Filters Pane */}
        {sbTab === "filters" && (
          <div className="flex-1 overflow-y-auto p-4 space-y-6 text-xs">
            <div>
              <div className="text-xs font-medium text-[var(--text-muted)] mb-2.5">
                Severity
              </div>
              <div className="space-y-1">
                {SEV_ORDER.map((s) => (
                  <label key={s} className="flex h-8 items-center gap-2.5 rounded-md px-1.5 hover:bg-[var(--bg-card)] cursor-pointer text-[var(--text-primary)] ui-transition">
                    <input
                      type="checkbox"
                      checked={sevFilter.has(s)}
                      onChange={(e) => {
                        const next = new Set(sevFilter);
                        if (e.target.checked) next.add(s);
                        else next.delete(s);
                        setSevFilter(next);
                      }}
                      className="h-3.5 w-3.5 accent-[var(--accent)]"
                    />
                    <span className="h-2 w-2 rounded-full" style={{ backgroundColor: SEV_COLORS[s] }} />
                    <span className="font-medium capitalize">{s.toLowerCase()}</span>
                  </label>
                ))}
              </div>
            </div>

            <div>
              <div className="text-xs font-medium text-[var(--text-muted)] mb-2.5">
                MITRE ATT&amp;CK phases
              </div>
              <div className="space-y-1">
                {Object.entries(data.domains).map(([dn, d]) => (
                  <label key={dn} className="flex h-8 items-center gap-2.5 rounded-md px-1.5 hover:bg-[var(--bg-card)] cursor-pointer text-[var(--text-primary)] ui-transition">
                    <input
                      type="checkbox"
                      checked={phaseFilter.has(dn)}
                      onChange={(e) => {
                        const next = new Set(phaseFilter);
                        if (e.target.checked) next.add(dn);
                        else next.delete(dn);
                        setPhaseFilter(next);
                      }}
                      className="h-3.5 w-3.5 accent-[var(--accent)]"
                    />
                    <span
                      className="h-2 w-2 rounded-[2px] shrink-0"
                      style={{ backgroundColor: PHASE_COLORS[dn] || "#85858b" }}
                    />
                    <span className="truncate flex-1">{dn}</span>
                    <span className="font-mono text-[11px] text-[var(--text-muted)] tabular-nums">{d.total}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] p-3 space-y-2">
              <div className="flex justify-between text-xs tabular-nums">
                <span className="text-[var(--text-secondary)]">Findings rendered</span>
                <span className="font-mono font-medium text-[var(--text-primary)]">
                  {renderedFindings} / {data.totals.total} ({pct}%)
                </span>
              </div>
              <div className="h-1.5 w-full rounded-[2px] bg-[var(--bg-deep)] overflow-hidden">
                <div
                  className="h-full bg-[var(--accent)] origin-left transition-transform duration-200"
                  style={{ transform: `scaleX(${pct / 100})` }}
                />
              </div>
            </div>
          </div>
        )}

        {/* Resources Pane */}
        {sbTab === "resources" && (
          <div className="flex flex-1 flex-col overflow-hidden p-4 space-y-3">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.5} />
              <input
                type="text"
                value={rQuery}
                onChange={(e) => setRQuery(e.target.value)}
                placeholder="Search resources (sg-, i-, bucket)"
                className="w-full h-8 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-page)] pl-8 pr-2.5 text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none ui-transition"
              />
            </div>
            <div className="flex items-center gap-2">
              <select
                value={rCat}
                onChange={(e) => setRCat(e.target.value)}
                className="flex-1 h-8 min-w-0 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-page)] px-2 text-xs text-[var(--text-primary)] focus:border-[var(--accent)] focus:outline-none"
              >
                <option value="">All categories</option>
                {resCats.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
              <label className="flex items-center gap-1.5 text-xs text-[var(--text-secondary)] whitespace-nowrap cursor-pointer">
                <input
                  type="checkbox"
                  checked={rOnly}
                  onChange={(e) => setROnly(e.target.checked)}
                  className="accent-[var(--accent)]"
                />
                Findings only
              </label>
            </div>

            <div className="text-xs text-[var(--text-muted)] tabular-nums">
              {apiMode
                ? `${apiResources.total} of ${apiResources.indexTotal} · ${apiResources.withFindings} with findings`
                : `${filteredLocalResources.length} of ${localRes.rows.length}`}
            </div>

            <div className="flex-1 overflow-y-auto space-y-1.5 pr-1">
              {resRows.map((r) => (
                <button
                  key={r.name}
                  type="button"
                  onClick={() => {
                    const expr = `res:"${r.name.replace(/"/g, "")}"`;
                    setQText(expr);
                    setSbTab("query");
                    runQuery(expr);
                  }}
                  className="flex w-full items-center justify-between gap-2 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] px-2.5 py-2 text-left hover:border-[var(--border-strong)] hover:bg-[var(--bg-raised)] ui-transition cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="truncate font-mono text-xs text-[var(--text-primary)]">
                      {r.name}
                    </div>
                    <div className="truncate text-[11px] text-[var(--text-muted)]">{r.cat || "unlinked"}</div>
                  </div>
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums ${
                      r.count > 0
                        ? "bg-[var(--sev-critical)]/15 text-[var(--sev-critical)]"
                        : "bg-[var(--bg-raised)] text-[var(--text-muted)]"
                    }`}
                  >
                    {r.count}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}
      </aside>

      {/* Graph Canvas */}
      <div className="relative flex-1 overflow-hidden bg-[var(--bg-page)]">
        <div ref={containerRef} className="h-full w-full" />

        {/* Canvas Controls */}
        <div className="absolute bottom-4 left-4 flex flex-wrap items-center gap-1 rounded-xl border border-[var(--border-strong)] bg-[var(--bg-card)] p-1 ui-popover-shadow">
          <button
            type="button"
            onClick={() => setShowHot((v) => !v)}
            className={`inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-xs font-medium ui-transition cursor-pointer ${
              showHot
                ? "bg-[var(--sev-critical)] text-white"
                : "text-[var(--text-secondary)] hover:bg-[var(--bg-raised)] hover:text-[var(--text-primary)]"
            }`}
          >
            <Flame className="h-3.5 w-3.5" strokeWidth={1.5} />
            {showHot ? "Exploitable path on" : "Exploitable path"}
          </button>

          <button
            type="button"
            onClick={expandAll}
            className="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-raised)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
          >
            {expandedChecks.size > 0 ? <Shrink className="h-3.5 w-3.5" strokeWidth={1.5} /> : <Expand className="h-3.5 w-3.5" strokeWidth={1.5} />}
            {expandedChecks.size > 0 ? "Collapse all" : "Expand all"}
          </button>

          <button
            type="button"
            onClick={() => {
              const order: LayoutKind[] = ["fcose", "breadthfirst", "concentric"];
              const next = order[(order.indexOf(layoutKind) + 1) % order.length];
              setLayoutKind(next);
              runCyLayout(next, true);
            }}
            className="inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-raised)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
          >
            <GitBranch className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.5} />
            Layout: {layoutKind === "fcose" ? "Organic" : layoutKind === "breadthfirst" ? "Hierarchy" : "Concentric"}
          </button>

          <div className="h-4 w-px bg-[var(--border-hairline)] mx-0.5" />

          <button
            type="button"
            onClick={() => cyRef.current?.zoom((cyRef.current?.zoom() || 1) * 1.25)}
            title="Zoom in"
            aria-label="Zoom in"
            className="flex h-8 w-8 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:bg-[var(--bg-raised)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
          >
            <ZoomIn className="h-4 w-4" strokeWidth={1.5} />
          </button>
          <button
            type="button"
            onClick={() => cyRef.current?.zoom((cyRef.current?.zoom() || 1) * 0.8)}
            title="Zoom out"
            aria-label="Zoom out"
            className="flex h-8 w-8 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:bg-[var(--bg-raised)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
          >
            <ZoomOut className="h-4 w-4" strokeWidth={1.5} />
          </button>
          <button
            type="button"
            onClick={() => cyRef.current?.fit(undefined, 45)}
            title="Fit to screen"
            aria-label="Fit to screen"
            className="flex h-8 w-8 items-center justify-center rounded-lg text-[var(--text-secondary)] hover:bg-[var(--bg-raised)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
          >
            <Maximize2 className="h-4 w-4" strokeWidth={1.5} />
          </button>
        </div>
      </div>

      {/* Right Inspector Drawer */}
      <aside className="w-80 lg:w-96 shrink-0 border-l border-[var(--border-hairline)] bg-[var(--bg-deep)] overflow-hidden">
        <NodeInspector
          data={data}
          target={inspectTarget}
          expandedChecks={expandedChecks}
          loadingChecks={loadingChecks}
          onJumpNode={(id) => jumpNode(id)}
          onToggleCheck={toggleCheck}
          onLoadCheckDetails={async (id) => {
            await loadCheck(id);
            onToast("Check details loaded");
          }}
        />
      </aside>
    </div>
  );
};
