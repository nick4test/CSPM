#!/usr/bin/env python3
"""Streamable-HTTP MCP server for the CDE AWS Security Report API.

Every MCP request must carry a CSPM API key (``csk_...``) either as
``Authorization: Bearer <key>`` or ``X-API-Key: <key>``. The key is verified
against the backend (``GET /api/auth/me``) and then forwarded on every
downstream call, so each caller only ever sees their own projects/reports.
"""

import argparse
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Annotated, Any, Literal, Optional

import httpx
import uvicorn
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AccessToken, TokenVerifier
from fastmcp.server.dependencies import get_access_token
from pydantic import Field

API_URL = os.getenv("CSPM_API_URL", "http://127.0.0.1:8000")
REQUEST_TIMEOUT = float(os.getenv("CSPM_MCP_TIMEOUT", "30"))
MAX_LIMIT = 500
MAX_UPLOAD_FILE_BYTES = 64 * 1024 * 1024
AUTH_CACHE_TTL = 15.0

_CLIENT: Optional[httpx.AsyncClient] = None
_AUTH_CACHE: dict[str, tuple[float, AccessToken]] = {}

DomainLiteral = Literal[
    "",
    "Initial Access",
    "Credential Access",
    "Privilege Escalation",
    "Defense Evasion",
    "Lateral Movement",
    "Data Exfiltration",
    "Impact & Persistence",
    "Other",
]
SeverityLiteral = Literal["", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
NodeKindLiteral = Literal["", "attacker", "acct", "domain", "check", "finding"]
EdgeKindLiteral = Literal["", "root", "acctDomain", "dc", "cf", "attackPath", "crossPath"]
DirectionLiteral = Literal["in", "out", "both"]

READ_ONLY = {"readOnlyHint": True, "idempotentHint": True}
DESTRUCTIVE = {"destructiveHint": True}


def _normalize_api_url(url: str) -> str:
    url = (url or "").strip().rstrip("/")
    if url.startswith("http://0.0.0.0"):
        url = "http://127.0.0.1" + url[len("http://0.0.0.0"):]
    elif url.startswith("https://0.0.0.0"):
        url = "https://127.0.0.1" + url[len("https://0.0.0.0"):]
    return url


def _get_client() -> httpx.AsyncClient:
    global _CLIENT
    if _CLIENT is None or _CLIENT.is_closed:
        _CLIENT = httpx.AsyncClient(
            base_url=API_URL,
            timeout=REQUEST_TIMEOUT,
            limits=httpx.Limits(max_connections=50, max_keepalive_connections=20),
        )
    return _CLIENT


class BackendApiKeyVerifier(TokenVerifier):
    """Accept only ``csk_...`` keys the backend reports as valid."""

    async def verify_token(self, token: str) -> Optional[AccessToken]:
        token = (token or "").strip()
        if not token.startswith("csk_"):
            return None

        cache_key = hashlib.sha256(token.encode()).hexdigest()
        now = time.monotonic()
        cached = _AUTH_CACHE.get(cache_key)
        if cached and cached[0] > now:
            return cached[1]

        try:
            client = _get_client()
            response = await client.get(
                "/api/auth/me", headers={"X-API-Key": token}, timeout=10.0
            )
        except httpx.HTTPError:
            return None
        if response.status_code != 200:
            _AUTH_CACHE.pop(cache_key, None)
            return None
        try:
            payload = response.json()
        except ValueError:
            return None
        user = payload.get("user") or {}
        tok = AccessToken(
            token=token,
            client_id=user.get("id") or "api-key",
            scopes=[],
            claims={
                "user": user,
                "dataset": payload.get("dataset") or {},
            },
        )
        _AUTH_CACHE[cache_key] = (now + AUTH_CACHE_TTL, tok)
        if len(_AUTH_CACHE) > 256:
            expired = [k for k, (exp, _) in _AUTH_CACHE.items() if exp <= now]
            for k in expired:
                _AUTH_CACHE.pop(k, None)
        return tok


mcp = FastMCP(
    name="cspm",
    instructions=(
        "Analyze AWS Cloud Security Posture Management (CSPM) project reports and "
        "build MITRE ATT&CK attack paths.\n\n"
        "Project Selection:\n"
        "- Call `list_projects` first if the user has multiple AWS accounts/reports, "
        "or `select_project` to switch the active project. Every analysis tool also "
        "accepts an optional `project_id` parameter.\n\n"
        "Building Attack Paths (recommended sequence):\n"
        "1) Call `graph_build_attack_paths` to automatically synthesize ranked, "
        "evidence-backed end-to-end MITRE ATT&CK chains (`Initial Access` -> "
        "`Credential Access` -> `Privilege Escalation` -> `Defense Evasion` -> "
        "`Lateral Movement` -> `Data Exfiltration` -> `Impact & Persistence`) plus "
        "multi-phase `resource_pivots`.\n"
        "2) Call `graph_resource_pivots` to locate choke-point AWS resources that "
        "bridge multiple attack phases.\n"
        "3) Drill into specific nodes/edges with `graph_query`, `graph_get_node`, "
        "`graph_neighbors`, or `graph_attack_paths` (node IDs: `attacker`, `acct`, "
        "`d:<phase>`, `d:<phase>:c<n>`, `d:<phase>:c<n>__f<n>`).\n"
        "4) Fetch full check/resource evidence with `get_check_findings`, "
        "`get_resource`, or `remediation_plan`."
    ),
    auth=BackendApiKeyVerifier(),
)


def _token() -> str:
    token = get_access_token()
    if token is None or not token.token:
        raise ToolError("authentication required: send a csk_... API key")
    return token.token


def _limit(value: int, default: int, maximum: int = MAX_LIMIT) -> int:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return max(1, min(value, maximum))


def _offset(value: int) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _trunc(text: Any, max_len: int = 220) -> str:
    s = str(text or "")
    if len(s) <= max_len:
        return s
    return s[: max_len - 1] + "…"


def _compact_finding(row: dict, compact: bool) -> dict:
    if not compact:
        return row
    out = {
        "severity": row.get("severity", ""),
        "domain": row.get("domain", ""),
        "mitre": row.get("mitre", ""),
        "svc": row.get("svc", ""),
        "check": row.get("check", ""),
        "checkId": row.get("checkId", ""),
        "resource": row.get("resource", ""),
        "detail": _trunc(row.get("detail", ""), 220),
        "ref": _trunc(row.get("ref", ""), 220),
        "gap": bool(row.get("gap", False)),
    }
    if row.get("findingId"):
        out["findingId"] = row["findingId"]
    return out


def _compact_node(node: dict, compact: bool) -> dict:
    if not compact:
        return node
    out = {
        "id": node.get("id", ""),
        "kind": node.get("kind", ""),
        "label": node.get("label", ""),
    }
    for k in (
        "severity", "domain", "mitre", "service", "check",
        "resource", "count", "total", "counts",
    ):
        if node.get(k) not in (None, "", {}):
            out[k] = node[k]
    if node.get("detail"):
        out["detail"] = _trunc(node["detail"], 200)
    if node.get("ref"):
        out["ref"] = _trunc(node["ref"], 200)
    return out


def _with_project(params: dict[str, Any], project_id: str) -> dict[str, Any]:
    out = {k: v for k, v in params.items() if v != "" and v is not None}
    pid = (project_id or "").strip()
    if pid:
        out["project"] = pid
    return out


async def _call(method: str, path: str, **kwargs: Any) -> Any:
    headers = dict(kwargs.pop("headers", {}) or {})
    headers["Authorization"] = f"Bearer {_token()}"
    client = _get_client()
    try:
        response = await client.request(method, path, headers=headers, **kwargs)
    except httpx.HTTPError as exc:
        raise ToolError(f"backend unreachable at {API_URL}: {exc}") from exc

    if response.status_code >= 400:
        detail: Any
        try:
            body = response.json()
            detail = body.get("error") or body.get("detail") or body
        except ValueError:
            detail = response.text
        raise ToolError(f"backend returned HTTP {response.status_code}: {detail}")

    if response.headers.get("content-type", "").startswith("application/json"):
        return response.json()
    return response.text


# ---------------------------------------------------------------------------
# MCP Resource & Prompts
# ---------------------------------------------------------------------------

@mcp.resource("cspm://schema/graph")
def graph_schema_reference() -> str:
    """Reference guide for graph node IDs, edge kinds, MITRE phases, and query syntax."""
    return json.dumps(
        {
            "node_kinds": {
                "attacker": "Root threat actor entry node (`attacker`).",
                "acct": "Target AWS account node (`acct`).",
                "domain": "MITRE ATT&CK phase node (`d:<phase>`, e.g. `d:Initial Access`).",
                "check": "Security check group (`d:<phase>:c<n>`, e.g. `d:Initial Access:c0`).",
                "finding": "Individual resource finding (`<checkId>__f<n>`, e.g. `d:Initial Access:c0__f0`).",
            },
            "edge_kinds": {
                "root": "attacker -> acct",
                "acctDomain": "acct -> d:<phase>",
                "attackPath": "attacker -> d:Initial Access and sequential MAIN_CHAIN phase transitions",
                "crossPath": "Cross-phase shortcuts (Initial Access->Privilege Escalation, Credential Access->Defense Evasion, Privilege Escalation->Data Exfiltration)",
                "dc": "d:<phase> -> check",
                "cf": "check -> finding",
            },
            "mitre_phases": {
                "Initial Access": "TA0001",
                "Credential Access": "TA0006",
                "Privilege Escalation": "TA0004",
                "Defense Evasion": "TA0005",
                "Lateral Movement": "TA0008",
                "Data Exfiltration": "TA0010",
                "Impact & Persistence": "TA0040",
            },
            "query_language": {
                "fields": ["sev", "dom", "svc", "res", "check", "txt", "detail", "fix", "kind", "gap", "mitre"],
                "operators": ["AND / space / &", "OR / |", "NOT / ! / ~", "( )", "comma-separated OR lists e.g. sev:critical,high"],
                "examples": [
                    "sev:critical,high",
                    'dom:"Initial Access" svc:s3',
                    "res:bucket OR txt:wildcard",
                    "not gap:true mitre:ta0001",
                ],
            },
        },
        indent=2,
    )


@mcp.prompt
def build_attack_path_report(
    target_phase: str = "Data Exfiltration",
    min_severity: str = "HIGH",
    project_id: str = "",
) -> str:
    """Guide the agent to synthesize concrete, evidence-backed attack paths for a project."""
    proj_note = f" for project `{project_id}`" if project_id else " for the active project"
    return (
        f"Build a concrete AWS attack-path analysis{proj_note} targeting `{target_phase}` "
        f"(minimum severity `{min_severity}`).\n"
        "Steps:\n"
        "1. Call `report_overview` to inspect overall posture and active project metadata.\n"
        "2. Call `graph_build_attack_paths` with your `target_phase` and `min_severity`.\n"
        "3. Call `graph_resource_pivots` to identify AWS resources spanning multiple MITRE phases.\n"
        "4. For top checks or pivot resources, call `get_check_findings` or `get_resource` to pull exact resource ARNs/IDs and details.\n"
        "5. Present step-by-step attack chains citing exact check IDs, resources, MITRE tactic IDs, and concrete remediations."
    )


@mcp.prompt
def investigate_resource_blast_radius(resource: str, project_id: str = "") -> str:
    """Guide the agent to trace blast radius and pivot paths around one AWS resource."""
    proj_note = f" in project `{project_id}`" if project_id else ""
    return (
        f"Investigate the security posture and attack-path blast radius of AWS resource `{resource}`{proj_note}:\n"
        "1. Call `get_resource` to see all findings and MITRE phases affecting this resource.\n"
        "2. Call `graph_query` with `resource` to obtain its finding/check node IDs.\n"
        "3. Call `graph_build_attack_paths` with `resource` and `graph_attack_paths` to trace upstream entry points and downstream impact."
    )


# ---------------------------------------------------------------------------
# Account & Project Management
# ---------------------------------------------------------------------------

@mcp.tool(tags={"account"}, annotations=READ_ONLY)
async def whoami() -> dict:
    """Show the authenticated user, active project, and all available projects."""
    return await _call("GET", "/api/auth/me")


@mcp.tool(tags={"projects"}, annotations=READ_ONLY)
async def list_projects() -> dict:
    """List all uploaded project JSON reports for the current user and show which is active."""
    data = await _call("GET", "/api/projects")
    projects = [
        {
            "id": p.get("id"),
            "name": p.get("name"),
            "active": p.get("active"),
            "profile": p.get("profile"),
            "regions": p.get("regions"),
            "filename": p.get("filename"),
            "findings": p.get("findings"),
            "permission_gaps": p.get("permission_gaps"),
            "severity_counts": p.get("severity_counts"),
            "uploaded_at": p.get("uploaded_at"),
        }
        for p in data.get("projects", [])
    ]
    return {
        "active_project_id": data.get("active_project_id", ""),
        "total": len(projects),
        "projects": projects,
    }


@mcp.tool(tags={"projects"})
async def select_project(
    project_id: Annotated[str, Field(description="Project ID returned by list_projects.")],
) -> dict:
    """Switch the active project report used by default in subsequent queries."""
    data = await _call("POST", f"/api/projects/{project_id.strip()}/select")
    ds = data.get("dataset") or {}
    return {
        "active_project_id": data.get("active_project_id"),
        "name": ds.get("name"),
        "profile": ds.get("profile"),
        "regions": ds.get("regions"),
        "findings": ds.get("findings"),
        "permission_gaps": ds.get("permission_gaps"),
    }


@mcp.tool(tags={"projects"})
async def rename_project(
    project_id: Annotated[str, Field(description="Project ID from list_projects.")],
    name: Annotated[str, Field(description="New display name for the project.")],
) -> dict:
    """Rename an existing uploaded project."""
    return await _call(
        "PATCH",
        f"/api/projects/{project_id.strip()}",
        json={"name": name.strip()},
    )


@mcp.tool(tags={"projects"}, annotations=READ_ONLY)
async def get_dataset_info(
    project_id: Annotated[str, Field(description="Optional project ID (defaults to active project).")] = "",
) -> dict:
    """Show metadata for the active (or specified) uploaded project report."""
    return await _call("GET", "/api/dataset", params=_with_project({}, project_id))


@mcp.tool(tags={"projects"})
async def upload_report(
    report: Annotated[Optional[dict], Field(description="Report JSON object (optional if file_path is provided).")] = None,
    file_path: Annotated[str, Field(description="Path to a local .json report file on disk (recommended for large reports).")] = "",
    filename: Annotated[str, Field(description="Optional filename stored in metadata.")] = "",
    project_name: Annotated[str, Field(description="Optional human-friendly project name.")] = "",
    project_id: Annotated[str, Field(description="Optional explicit project ID to create or replace.")] = "",
    overwrite: Annotated[bool, Field(description="Overwrite existing project with same slug/id when true.")] = False,
) -> dict:
    """Upload a CSPM JSON report as a project (from a dict or a local .json file path)."""
    if file_path:
        p = Path(file_path).expanduser()
        if not p.is_file():
            raise ToolError(f"file not found: {file_path}")
        if p.suffix.lower() != ".json":
            raise ToolError("only .json files are supported")
        size = p.stat().st_size
        if size > MAX_UPLOAD_FILE_BYTES:
            raise ToolError("file exceeds 64 MB upload limit")
        body = p.read_bytes()
        if not filename:
            filename = p.name
    elif report is not None:
        body = json.dumps(report, separators=(",", ":")).encode("utf-8")
    else:
        raise ToolError("provide either 'report' (JSON object) or 'file_path' (local .json path)")

    headers = {"Content-Type": "application/json"}
    if filename:
        headers["X-Filename"] = filename
    if project_name:
        headers["X-Project-Name"] = project_name

    params: dict[str, Any] = {"activate": "true", "overwrite": "true" if overwrite else "false"}
    if project_name:
        params["name"] = project_name
    if project_id:
        params["project_id"] = project_id

    return await _call("POST", "/api/projects", content=body, headers=headers, params=params)


@mcp.tool(tags={"projects"}, annotations=DESTRUCTIVE)
async def delete_project(
    project_id: Annotated[str, Field(description="Project ID from list_projects.")],
) -> dict:
    """Delete a specific project report by project_id."""
    return await _call("DELETE", f"/api/projects/{project_id.strip()}")


@mcp.tool(tags={"projects"}, annotations=DESTRUCTIVE)
async def delete_report(
    project_id: Annotated[str, Field(description="Optional project ID (defaults to active project).")] = "",
) -> dict:
    """Delete the active (or specified) project report."""
    return await _call("DELETE", "/api/dataset", params=_with_project({}, project_id))


# ---------------------------------------------------------------------------
# High-Level Summaries & Remediation
# ---------------------------------------------------------------------------

@mcp.tool(tags={"posture"}, annotations=READ_ONLY)
async def report_overview(
    project_id: Annotated[str, Field(description="Optional project ID (defaults to active project).")] = "",
) -> dict:
    """Return an executive posture overview: project info, severity totals, MITRE phase breakdown,
    top failing checks, and scanned AWS resource counts."""
    meta = await _call("GET", "/api/meta", params=_with_project({}, project_id))
    if not meta.get("available"):
        return {
            "available": False,
            "message": "No report uploaded yet. Use upload_report or select_project.",
            "projects": meta.get("projects", []),
        }

    phases = []
    for d in meta.get("domains", []):
        checks_sorted = sorted(
            d.get("checks", []),
            key=lambda c: (
                {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(c.get("worst", "INFO"), 9),
                -c.get("count", 0),
            ),
        )
        phases.append({
            "domain": d.get("domain"),
            "mitre": d.get("mitre", ""),
            "domain_node_id": f"d:{d.get('domain')}",
            "findings": d.get("findings", 0),
            "worst": d.get("worst", "INFO"),
            "counts": d.get("counts", {}),
            "check_count": len(checks_sorted),
            "gap_count": len(d.get("gapList", [])),
            "top_checks": [
                {
                    "id": c.get("id"),
                    "check": c.get("check"),
                    "svc": c.get("svc", ""),
                    "worst": c.get("worst"),
                    "count": c.get("count"),
                }
                for c in checks_sorted[:5]
            ],
        })

    return {
        "available": True,
        "project_id": meta.get("project_id", ""),
        "project_name": meta.get("project_name", ""),
        "profile": meta.get("profile", ""),
        "regions": meta.get("regions", ""),
        "generated_at": meta.get("generated_at", ""),
        "totals": meta.get("totals", {}),
        "findings_linked": meta.get("findings_linked", 0),
        "resource_total": meta.get("resource_total", 0),
        "phases": phases,
        "scanned_resources": meta.get("scanned_resources", []),
        "available_projects": [
            {"id": p.get("id"), "name": p.get("name"), "active": p.get("active")}
            for p in meta.get("projects", [])
        ],
    }


@mcp.tool(tags={"posture"}, annotations=READ_ONLY)
async def list_checks(
    domain: Annotated[DomainLiteral, Field(description="Optional MITRE phase filter.")] = "",
    severity: Annotated[str, Field(description="Comma-separated severities e.g. 'CRITICAL,HIGH'.")] = "",
    query: Annotated[str, Field(description="Optional substring filter on check name/resources/detail.")] = "",
    sort: Annotated[Literal["severity", "count", "check"], Field(description="Sort order.")] = "severity",
    limit: Annotated[int, Field(description="Page size (1-500).", ge=1, le=500)] = 50,
    offset: Annotated[int, Field(description="Rows to skip.", ge=0)] = 0,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """List aggregated security checks (preferred over raw findings for broad posture review)."""
    lim = _limit(limit, 50)
    off = _offset(offset)
    res = await _call(
        "GET",
        "/api/checks/list",
        params=_with_project(
            {
                "domain": domain,
                "severity": severity.upper(),
                "q": query,
                "sort": sort,
                "limit": lim,
                "offset": off,
            },
            project_id,
        ),
    )
    rows = res.get("rows", [])
    total = res.get("total", len(rows))
    return {
        "total": total,
        "returned": len(rows),
        "has_more": off + len(rows) < total,
        "next_offset": off + len(rows) if off + len(rows) < total else None,
        "checks": rows,
    }


@mcp.tool(tags={"posture"}, annotations=READ_ONLY)
async def remediation_plan(
    severity: Annotated[str, Field(description="Comma-separated severities to prioritize.")] = "CRITICAL,HIGH",
    domain: Annotated[DomainLiteral, Field(description="Optional MITRE phase filter.")] = "",
    limit: Annotated[int, Field(description="Max checks to include (1-100).", ge=1, le=100)] = 25,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Generate a prioritized remediation plan grouped by failing security check."""
    lim = _limit(limit, 25, 100)
    res = await _call(
        "GET",
        "/api/checks/list",
        params=_with_project(
            {
                "domain": domain,
                "severity": severity.upper(),
                "sort": "severity",
                "limit": lim,
                "offset": 0,
            },
            project_id,
        ),
    )
    actions = []
    for idx, c in enumerate(res.get("rows", []), start=1):
        actions.append({
            "priority": idx,
            "severity": c.get("worst"),
            "domain": c.get("domain"),
            "mitre": c.get("mitre"),
            "service": c.get("svc"),
            "check": c.get("check"),
            "check_id": c.get("id"),
            "affected_findings": c.get("count"),
            "unique_resources": c.get("unique_resources"),
            "sample_resources": c.get("sample_resources", [])[:5],
            "recommendation": c.get("recommendation", ""),
        })
    return {
        "severity_filter": severity.upper(),
        "total_matching_checks": res.get("total", len(actions)),
        "actions": actions,
    }


# ---------------------------------------------------------------------------
# Findings, Queries, Checks & Resources
# ---------------------------------------------------------------------------

@mcp.tool(tags={"findings"}, annotations=READ_ONLY)
async def list_findings(
    query: Annotated[str, Field(description="Optional query expression e.g. 'svc:s3 sev:critical,high'.")] = "",
    domain: Annotated[DomainLiteral, Field(description="Exact MITRE phase filter.")] = "",
    severity: Annotated[str, Field(description="Comma-separated severities e.g. 'CRITICAL,HIGH'.")] = "",
    kind: Annotated[Literal["all", "finding", "gap"], Field(description="Filter by audit finding or permission gap.")] = "all",
    sort: Annotated[Literal["severity", "domain", "check", "svc", "resource"], Field(description="Sort column.")] = "severity",
    compact: Annotated[bool, Field(description="Truncate long detail/fix fields (default true).")] = True,
    limit: Annotated[int, Field(description="Page size (1-500).", ge=1, le=500)] = 50,
    offset: Annotated[int, Field(description="Rows to skip.", ge=0)] = 0,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """List individual findings and permission gaps with filtering, sorting, and pagination."""
    gap = {"finding": "f", "gap": "g"}.get((kind or "").strip().lower(), "")
    lim = _limit(limit, 50)
    off = _offset(offset)
    res = await _call(
        "GET",
        "/api/findings",
        params=_with_project(
            {
                "q": query,
                "dom": domain,
                "sev": severity.upper(),
                "gap": gap,
                "sort": sort,
                "dir": 1,
                "limit": lim,
                "offset": off,
            },
            project_id,
        ),
    )
    if res.get("error"):
        raise ToolError(f"query error: {res['error']}")
    rows = [_compact_finding(r, compact) for r in res.get("rows", [])]
    total = res.get("total", len(rows))
    return {
        "total": total,
        "returned": len(rows),
        "has_more": off + len(rows) < total,
        "next_offset": off + len(rows) if off + len(rows) < total else None,
        "ms": res.get("ms", 0),
        "rows": rows,
    }


@mcp.tool(tags={"findings"}, annotations=READ_ONLY)
async def query_findings(
    query: Annotated[str, Field(description="Boolean/fielded query e.g. 'sev:critical,high (svc:s3 OR svc:iam) not gap:true'.")],
    limit: Annotated[int, Field(description="Max rows returned (1-500).", ge=1, le=500)] = 50,
    compact: Annotated[bool, Field(description="Truncate long detail/fix strings (default true).")] = True,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Run a boolean/fielded report query and get summary statistics plus matching rows.
    Fields: sev, dom/phase, svc, res, check, txt, detail, fix, kind, gap, mitre."""
    lim = _limit(limit, 50)
    payload: dict[str, Any] = {"q": query, "limit": lim}
    if project_id.strip():
        payload["project"] = project_id.strip()
    res = await _call("POST", "/api/query", json=payload)
    if res.get("error"):
        raise ToolError(f"query error: {res['error']}")
    rows = [_compact_finding(r, compact) for r in res.get("rows", [])]
    total = res.get("total", len(rows))
    return {
        "total": total,
        "returned": len(rows),
        "has_more": len(rows) < total,
        "ms": res.get("ms", 0),
        "summary": res.get("summary", {}),
        "checkIds": res.get("checkIds", []),
        "rows": rows,
    }


@mcp.tool(tags={"findings"}, annotations=READ_ONLY)
async def get_check_findings(
    check_id: Annotated[str, Field(description="Check node ID e.g. 'd:Initial Access:c0' from report_overview or list_checks.")],
    limit: Annotated[int, Field(description="Page size (1-500).", ge=1, le=500)] = 50,
    offset: Annotated[int, Field(description="Rows to skip.", ge=0)] = 0,
    compact: Annotated[bool, Field(description="Truncate long detail/fix strings.")] = True,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Return findings for one check_id, paginated."""
    res = await _call(
        "GET",
        "/api/checks",
        params=_with_project({"id": check_id}, project_id),
    )
    all_rows = res.get("findings", [])
    lim = _limit(limit, 50)
    off = _offset(offset)
    page = all_rows[off:off + lim]
    if compact:
        page = [
            {
                "check": f.get("check", ""),
                "resource": f.get("resource", ""),
                "severity": f.get("severity", ""),
                "detail": _trunc(f.get("detail", ""), 220),
                "ref": _trunc(f.get("ref", ""), 220),
            }
            for f in page
        ]
    return {
        "check_id": check_id,
        "total": len(all_rows),
        "returned": len(page),
        "has_more": off + len(page) < len(all_rows),
        "next_offset": off + len(page) if off + len(page) < len(all_rows) else None,
        "findings": page,
    }


@mcp.tool(tags={"resources"}, annotations=READ_ONLY)
async def list_resources(
    query: Annotated[str, Field(description="Substring match on resource name.")] = "",
    category: Annotated[str, Field(description="Substring match on AWS resource category e.g. 'S3 Buckets'.")] = "",
    only_with_findings: Annotated[bool, Field(description="Skip resources with 0 findings when true.")] = False,
    limit: Annotated[int, Field(description="Page size (1-500).", ge=1, le=500)] = 50,
    offset: Annotated[int, Field(description="Rows to skip.", ge=0)] = 0,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """List scanned AWS resources and their attached finding counts."""
    lim = _limit(limit, 50)
    off = _offset(offset)
    res = await _call(
        "GET",
        "/api/resources",
        params=_with_project(
            {
                "q": query,
                "cat": category,
                "only": "1" if only_with_findings else "",
                "limit": lim,
                "offset": off,
            },
            project_id,
        ),
    )
    rows = res.get("rows", [])
    total = res.get("total", len(rows))
    return {
        "total": total,
        "returned": len(rows),
        "has_more": off + len(rows) < total,
        "next_offset": off + len(rows) if off + len(rows) < total else None,
        "index_total": res.get("index_total", 0),
        "with_findings": res.get("with_findings", 0),
        "linked": res.get("linked", 0),
        "rows": rows,
    }


@mcp.tool(tags={"resources"}, annotations=READ_ONLY)
async def get_resource(
    resource: Annotated[str, Field(description="Exact AWS resource name/ARN/ID from list_resources or findings.")],
    compact: Annotated[bool, Field(description="Truncate long detail/fix strings.")] = True,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Inspect a single AWS resource: categories, worst severity, failing checks, and all findings."""
    res = await _call(
        "GET",
        "/api/resource",
        params=_with_project({"name": resource}, project_id),
    )
    res["findings"] = [_compact_finding(f, compact) for f in res.get("findings", [])]
    return res


# ---------------------------------------------------------------------------
# Attack-Path Graph Query & Path-Building Tools
# ---------------------------------------------------------------------------

@mcp.tool(tags={"graph", "attack-paths"}, annotations=READ_ONLY)
async def graph_build_attack_paths(
    target_phase: Annotated[DomainLiteral, Field(description="Destination MITRE phase (empty = auto-select highest-impact reachable phases).")] = "",
    source_phase: Annotated[DomainLiteral, Field(description="Starting MITRE phase (default 'Initial Access').")] = "Initial Access",
    min_severity: Annotated[Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], Field(description="Minimum finding severity to prioritize in chain steps.")] = "HIGH",
    resource: Annotated[str, Field(description="Optional resource name/ARN substring to focus paths involving a specific asset.")] = "",
    service: Annotated[str, Field(description="Optional AWS service filter e.g. 'S3', 'IAM', 'EC2', 'RDS', 'Security'.")] = "",
    max_paths: Annotated[int, Field(description="Maximum synthesized attack paths to return (1-30).", ge=1, le=30)] = 8,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Synthesize concrete, ranked MITRE ATT&CK attack paths populated with failing checks,
    affected resources, shared cross-phase pivot resources, and risk scores.

    Use this tool FIRST when asked to build or analyze attack paths for an AWS account."""
    return await _call(
        "GET",
        "/api/graph/build-paths",
        params=_with_project(
            {
                "source_phase": source_phase,
                "target_phase": target_phase,
                "min_severity": min_severity,
                "resource": resource,
                "service": service,
                "max_paths": _limit(max_paths, 8, 30),
            },
            project_id,
        ),
    )


@mcp.tool(tags={"graph", "attack-paths"}, annotations=READ_ONLY)
async def graph_resource_pivots(
    min_phases: Annotated[int, Field(description="Minimum distinct MITRE phases a resource must touch (default 2 for cross-phase pivots).", ge=1, le=7)] = 2,
    min_findings: Annotated[int, Field(description="Minimum finding count on the resource.", ge=1, le=100)] = 2,
    severity: Annotated[str, Field(description="Optional comma-separated severity filter e.g. 'CRITICAL,HIGH'.")] = "",
    query: Annotated[str, Field(description="Optional substring filter on resource name or category.")] = "",
    limit: Annotated[int, Field(description="Max pivot resources returned (1-200).", ge=1, le=200)] = 30,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Identify choke-point AWS resources that span multiple MITRE ATT&CK phases or accumulate
    multiple security findings, ordered by phase breadth and severity."""
    return await _call(
        "GET",
        "/api/graph/pivots",
        params=_with_project(
            {
                "min_phases": min_phases,
                "min_findings": min_findings,
                "severity": severity.upper(),
                "q": query,
                "limit": _limit(limit, 30, 200),
            },
            project_id,
        ),
    )


@mcp.tool(tags={"graph"}, annotations=READ_ONLY)
async def graph_stats(
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Attack-path graph summary: node/edge counts, MITRE phases, MAIN_CHAIN, and CROSS_PATHS."""
    return await _call("GET", "/api/graph/stats", params=_with_project({}, project_id))


@mcp.tool(tags={"graph"}, annotations=READ_ONLY)
async def graph_list_nodes(
    kind: Annotated[NodeKindLiteral, Field(description="Filter by node kind.")] = "",
    query: Annotated[str, Field(description="Substring match over node fields.")] = "",
    domain: Annotated[DomainLiteral, Field(description="Exact MITRE phase filter.")] = "",
    severity: Annotated[str, Field(description="Comma-separated severities e.g. 'CRITICAL,HIGH'.")] = "",
    check: Annotated[str, Field(description="Substring match on check name.")] = "",
    resource: Annotated[str, Field(description="Substring match on resource name.")] = "",
    compact: Annotated[bool, Field(description="Omit verbose fields (default true).")] = True,
    limit: Annotated[int, Field(description="Page size (1-500).", ge=1, le=500)] = 50,
    offset: Annotated[int, Field(description="Rows to skip.", ge=0)] = 0,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """List attack-path graph nodes. Node IDs: `attacker`, `acct`, `d:<phase>`, `d:<phase>:c<n>`, `<checkId>__f<n>`."""
    lim = _limit(limit, 50)
    off = _offset(offset)
    res = await _call(
        "GET",
        "/api/graph/nodes",
        params=_with_project(
            {
                "kind": kind,
                "q": query,
                "domain": domain,
                "severity": severity.upper(),
                "check": check,
                "resource": resource,
                "limit": lim,
                "offset": off,
            },
            project_id,
        ),
    )
    rows = [_compact_node(n, compact) for n in res.get("rows", [])]
    total = res.get("total", len(rows))
    return {
        "total": total,
        "returned": len(rows),
        "has_more": off + len(rows) < total,
        "next_offset": off + len(rows) if off + len(rows) < total else None,
        "rows": rows,
    }


@mcp.tool(tags={"graph"}, annotations=READ_ONLY)
async def graph_get_node(
    node_id: Annotated[str, Field(description="Node ID e.g. 'attacker', 'd:Initial Access', 'd:Initial Access:c0', or 'd:Initial Access:c0__f0'.")],
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Return one graph node plus its incoming/outgoing edges and neighbor summaries."""
    return await _call(
        "GET",
        "/api/graph/node",
        params=_with_project({"id": node_id}, project_id),
    )


@mcp.tool(tags={"graph"}, annotations=READ_ONLY)
async def graph_list_edges(
    kind: Annotated[EdgeKindLiteral, Field(description="Filter by edge kind.")] = "",
    source: Annotated[str, Field(description="Exact source node ID.")] = "",
    target: Annotated[str, Field(description="Exact target node ID.")] = "",
    limit: Annotated[int, Field(description="Page size (1-500).", ge=1, le=500)] = 50,
    offset: Annotated[int, Field(description="Rows to skip.", ge=0)] = 0,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """List attack-path graph edges (root, acctDomain, dc, cf, attackPath, crossPath)."""
    return await _call(
        "GET",
        "/api/graph/edges",
        params=_with_project(
            {
                "kind": kind,
                "source": source,
                "target": target,
                "limit": _limit(limit, 50),
                "offset": _offset(offset),
            },
            project_id,
        ),
    )


@mcp.tool(tags={"graph"}, annotations=READ_ONLY)
async def graph_neighbors(
    node_id: Annotated[str, Field(description="Starting node ID.")],
    direction: Annotated[DirectionLiteral, Field(description="Traversal direction ('in', 'out', or 'both').")] = "both",
    depth: Annotated[int, Field(description="Hops to expand (1-6).", ge=1, le=6)] = 1,
    compact: Annotated[bool, Field(description="Omit verbose fields (default true).")] = True,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Return the induced subgraph within `depth` hops of a node."""
    res = await _call(
        "GET",
        "/api/graph/neighbors",
        params=_with_project(
            {
                "id": node_id,
                "direction": direction,
                "depth": max(1, min(int(depth), 6)),
            },
            project_id,
        ),
    )
    res["nodes"] = [_compact_node(n, compact) for n in res.get("nodes", [])]
    return res


@mcp.tool(tags={"graph"}, annotations=READ_ONLY)
async def graph_search(
    query: Annotated[str, Field(description="Substring over node id/label/domain/check/resource/detail/ref/service.")],
    kind: Annotated[NodeKindLiteral, Field(description="Optional node kind filter.")] = "",
    domain: Annotated[DomainLiteral, Field(description="Optional exact MITRE phase.")] = "",
    severity: Annotated[str, Field(description="Comma-separated severities e.g. 'CRITICAL,HIGH'.")] = "",
    compact: Annotated[bool, Field(description="Omit verbose fields (default true).")] = True,
    limit: Annotated[int, Field(description="Max nodes returned (1-500).", ge=1, le=500)] = 50,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Search the attack-path graph and return matching nodes plus connecting edges."""
    res = await _call(
        "GET",
        "/api/graph/search",
        params=_with_project(
            {
                "q": query,
                "kind": kind,
                "domain": domain,
                "severity": severity.upper(),
                "limit": _limit(limit, 50),
            },
            project_id,
        ),
    )
    res["nodes"] = [_compact_node(n, compact) for n in res.get("nodes", [])]
    return res


@mcp.tool(tags={"graph"}, annotations=READ_ONLY)
async def graph_query(
    query: Annotated[str, Field(description="Substring over node fields.")] = "",
    kind: Annotated[NodeKindLiteral, Field(description="Node kind filter.")] = "",
    domain: Annotated[DomainLiteral, Field(description="MITRE phase filter.")] = "",
    severity: Annotated[str, Field(description="Comma-separated severities e.g. 'CRITICAL,HIGH'.")] = "",
    check: Annotated[str, Field(description="Check name substring.")] = "",
    resource: Annotated[str, Field(description="Resource name substring.")] = "",
    limit: Annotated[int, Field(description="Max nodes returned (1-500).", ge=1, le=500)] = 50,
    include_edges: Annotated[bool, Field(description="Include edges connected to returned nodes.")] = True,
    compact: Annotated[bool, Field(description="Omit verbose fields (default true).")] = True,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Filter graph nodes by kind/domain/severity/check/resource and return connected edges for traversal."""
    res = await _call(
        "GET",
        "/api/graph/query",
        params=_with_project(
            {
                "q": query,
                "kind": kind,
                "domain": domain,
                "severity": severity.upper(),
                "check": check,
                "resource": resource,
                "limit": _limit(limit, 50),
                "include_edges": "1" if include_edges else "0",
            },
            project_id,
        ),
    )
    res["nodes"] = [_compact_node(n, compact) for n in res.get("nodes", [])]
    return res


@mcp.tool(tags={"graph", "attack-paths"}, annotations=READ_ONLY)
async def graph_attack_paths(
    target: Annotated[str, Field(description="Destination node ID (e.g. 'd:Data Exfiltration', 'Data Exfiltration', 'd:Data Exfiltration:c0', or '<checkId>__f0').")],
    source: Annotated[str, Field(description="Starting node ID (default 'attacker').")] = "attacker",
    max_depth: Annotated[int, Field(description="Maximum hops (1-20).", ge=1, le=20)] = 12,
    max_paths: Annotated[int, Field(description="Maximum paths returned (1-200).", ge=1, le=200)] = 20,
    include_acct_shortcuts: Annotated[bool, Field(description="Include direct attacker->acct->domain shortcuts (default false).")] = False,
    project_id: Annotated[str, Field(description="Optional project ID.")] = "",
) -> dict:
    """Enumerate shortest directed graph paths from `source` to `target` using BFS.
    Accepts either prefixed phase IDs (`d:Data Exfiltration`) or bare phase names (`Data Exfiltration`)."""
    return await _call(
        "GET",
        "/api/graph/paths",
        params=_with_project(
            {
                "source": source,
                "target": target,
                "max_depth": max(1, min(int(max_depth), 20)),
                "max_paths": max(1, min(int(max_paths), 200)),
                "include_acct_shortcuts": "true" if include_acct_shortcuts else "false",
            },
            project_id,
        ),
    )


class ApiKeyHeaderMiddleware:
    """Let clients use ``X-API-Key`` by mirroring it into ``Authorization``."""

    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") in ("http", "websocket"):
            headers = list(scope.get("headers", []))
            has_bearer = any(
                name.lower() == b"authorization" for name, _ in headers
            )
            if not has_bearer:
                for name, value in headers:
                    if name.lower() == b"x-api-key":
                        key = value.strip()
                        if key:
                            headers.append((b"authorization", b"Bearer " + key))
                        break
                scope = dict(scope)
                scope["headers"] = headers
        await self.app(scope, receive, send)


def build_app(host: str, port: int, path: str = "/mcp", stateless: bool = True):
    app = mcp.http_app(
        path=path,
        transport="http",
        stateless_http=stateless,
        allowed_hosts=["*", host, "127.0.0.1", "localhost"],
    )
    return ApiKeyHeaderMiddleware(app)


def main() -> None:
    global API_URL

    parser = argparse.ArgumentParser(description="CSPM streamable-HTTP MCP server")
    parser.add_argument("--host", default=os.getenv("CSPM_MCP_HOST", "0.0.0.0"))
    parser.add_argument(
        "--port", type=int, default=int(os.getenv("CSPM_MCP_PORT", "8765"))
    )
    parser.add_argument(
        "--api-url",
        default=os.getenv("CSPM_API_URL", "http://127.0.0.1:8000"),
        help="Base URL of the backend API",
    )
    parser.add_argument("--path", default=os.getenv("CSPM_MCP_PATH", "/mcp"))
    parser.add_argument(
        "--stateful",
        action="store_true",
        help="Keep MCP sessions (default is stateless streamable HTTP)",
    )
    args = parser.parse_args()

    API_URL = _normalize_api_url(args.api_url)
    app = build_app(args.host, args.port, args.path, stateless=not args.stateful)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
