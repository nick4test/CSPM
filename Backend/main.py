from collections import deque
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import hashlib
import json
import re
import threading
import time
from pathlib import Path

import auth
import scanner
import storage

app = FastAPI(title="CDE AWS Security Report API")

FRONTEND_DIR = Path(__file__).parent.parent / "frontend"

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

DOMAIN_ORDER = [
    "Initial Access", "Credential Access", "Privilege Escalation",
    "Defense Evasion", "Lateral Movement", "Data Exfiltration",
    "Impact & Persistence"
]

DOMAIN_CHECKS = {
    "Initial Access": [
        "Unrestricted SSH Access", "Unrestricted RDP Access", "Unrestricted FTP Access",
        "Unrestricted HTTP Access", "Unrestricted HTTPS Access",
        "Unrestricted MSSQL Database Access",
        "Unrestricted Inbound Traffic on Remote Server Administration Ports",
        "Unrestricted Security Group Ingress on Uncommon Ports",
        "Unrestricted Network ACL Inbound Traffic", "Instances With Public IP Address",
        "Internet Facing ELBv2 Load Balancers", "ELBv2 ALB Security Policy",
        "ELBv2 NLB Listener Security",
        "Enable HTTP to HTTPS Redirect for Application Load Balancers",
        "Buckets With Incomplete Public Access Block",
        "Buckets With Public s3:ListBucket", "Buckets With Wildcard Principal in Policy"
    ],
    "Credential Access": [
        "Weak IAM Password Policy", "IAM Password Policy Not Set", "Unused IAM User",
        "Secrets Not Using a Customer-Managed Key",
        "CMKs Without Automatic Rotation Enabled",
        "EC2 Serial Console Access Enabled", "Instances With IMDSv1 Enabled",
        "Key Pairs Not Associated With Any Running Instance"
    ],
    "Privilege Escalation": [
        "Users With Administrator/PowerUser Policy Attached",
        "Users Inheriting Admin Access Via Group Membership",
        "Groups With Administrator/PowerUser Policy Attached",
        "Overprivileged Inline Role Policies",
        "Policies With Potential Privilege-Escalation Combo",
        "Roles Without Permission Boundary",
        "Key Policies With Wildcard Principal",
    ],
    "Defense Evasion": [
        "Trails Not Actively Logging", "Trails Without SSE-KMS Encryption",
        "CloudTrail Data Events", "CloudTrail Lookup Failed",
        "ELBv2 Access Log", "Buckets Without Access Logging",
        "Security Group Excessive Counts",
        "Security Group Name Prefixed With 'launch-wizard'"
    ],
    "Lateral Movement": [
        "Unrestricted Network ACL Outbound Traffic", "VPC Endpoint Exposed",
        "Buckets Without VPC Endpoint Restriction",
        "Stopped Instances With Stale Role (>90d)",
        "ELBv2 Minimum Number of EC2 Target Instances"
    ],
    "Data Exfiltration": [
        "AMIs Shared With External Accounts", "EBS Snapshots Shared Externally",
        "Unencrypted EBS Volumes", "RDS Master Username",
        "S3 Bucket MFA Delete Enabled", "Buckets Without Versioning Enabled",
        "Buckets With Replication Configured",
        "S3 Object Lock", "RDS Default Port", "RDS Auto Minor Version Upgrade"
    ],
    "Impact & Persistence": [
        "EC2 Instance Termination Protection",
        "ELBv2 Elastic Load Balancing Deletion Protection",
        "Instance Deletion Protection", "EC2 Instance Too Old",
        "EBS Volumes Attached To Stopped EC2 Instances",
        "Unused Elastic Network Interfaces", "EC2 Instance Detailed Monitoring",
        "Lambda Using Supported Runtime Environment",
        "No SNS Topics Found", "No SQS Queues Found"
    ]
}

CHECK_TO_DOMAIN = {}
for _domain, _checks in DOMAIN_CHECKS.items():
    for _check in _checks:
        CHECK_TO_DOMAIN[_check] = _domain

MITRE = {
    "Initial Access": "TA0001",
    "Credential Access": "TA0006",
    "Privilege Escalation": "TA0004",
    "Defense Evasion": "TA0005",
    "Lateral Movement": "TA0008",
    "Data Exfiltration": "TA0010",
    "Impact & Persistence": "TA0040",
}

MAIN_CHAIN = [
    ["Initial Access", "Credential Access"],
    ["Credential Access", "Privilege Escalation"],
    ["Privilege Escalation", "Defense Evasion"],
    ["Defense Evasion", "Lateral Movement"],
    ["Lateral Movement", "Data Exfiltration"],
    ["Data Exfiltration", "Impact & Persistence"],
]

CROSS_PATHS = [
    ["Initial Access", "Privilege Escalation"],
    ["Credential Access", "Defense Evasion"],
    ["Privilege Escalation", "Data Exfiltration"],
]

SERVICE_MAP = [
    (re.compile(r"s3|bucket|object lock", re.I), "S3"),
    (re.compile(r"elb|load balancer|target group|target instance|deletion protection|http to https|https redirect|access log|nlb|alb", re.I), "ELB"),
    (re.compile(r"network acl|acl-|vpc|eni-|network interface|subnet|endpoint", re.I), "Network"),
    (re.compile(r"rdp|ssh|mssql|ftp|unrestricted (inbound|http|https)|ports?$|security group|sg-|launch-wizard|remote server administration|uncommon ports", re.I), "Security"),
    (re.compile(r"cloudtrail|trail", re.I), "CloudTrail"),
    (re.compile(r"rds|postgres|mysql|maria|aurora|database", re.I), "RDS"),
    (re.compile(r"ebs|snapshot|snap-|ami-|volume", re.I), "EBS"),
    (re.compile(r"ec2|instance|imds|key pair|serial console|termination protection|monitoring", re.I), "EC2"),
    (re.compile(r"lambda|function|runtime", re.I), "Lambda"),
    (re.compile(r"iam|policy|permission boundary|password policy|administrator|poweruser|privilege|admin access|password|role|group|user", re.I), "IAM"),
    (re.compile(r"secret", re.I), "Secrets"),
    (re.compile(r"kms|cmk|customer-managed key|key rotation|sse-kms|key polic", re.I), "KMS"),
    (re.compile(r"sns topic", re.I), "SNS"),
    (re.compile(r"sqs queue", re.I), "SQS"),
    (re.compile(r"certificate|acm", re.I), "ACM"),
]


def classify_service(check: str, resource: str = "") -> str:
    hay = f"{check or ''} {resource or ''}"
    for pattern, name in SERVICE_MAP:
        if pattern.search(hay):
            return name
    return "Account"


def classify_domain(check: str, is_gap: bool = False) -> str:
    if check in CHECK_TO_DOMAIN:
        return CHECK_TO_DOMAIN[check]
    low = (check or "").lower()
    if is_gap or low.endswith(" failed") or low.endswith(" denied"):
        return "Defense Evasion"
    if any(k in low for k in ("public", "unrestricted", "internet facing", "listener", "wildcard principal")):
        return "Initial Access"
    if any(k in low for k in ("password", "secret", "kms", "cmk", "imds", "key pair", "serial")):
        return "Credential Access"
    if any(k in low for k in ("admin", "poweruser", "privilege", "boundary", "inline")):
        return "Privilege Escalation"
    if any(k in low for k in ("trail", "logging", "log", "launch-wizard")):
        return "Defense Evasion"
    if any(k in low for k in ("vpc", "nacl", "endpoint", "stale role")):
        return "Lateral Movement"
    if any(k in low for k in ("exfil", "snapshot", "ami", "unencrypted", "replication", "versioning", "object lock", "mfa delete", "rds")):
        return "Data Exfiltration"
    if any(k in low for k in ("termination", "deletion", "lambda", "no iam", "no vpc", "no instance", "no load", "no rds", "no sns", "no sqs")):
        return "Impact & Persistence"
    return "Other"


# ---------------------------------------------------------------------------
# Data loading & per-project cache
# ---------------------------------------------------------------------------

_CORE_KEYS = {"check", "resource", "severity", "detail", "recommendation", "ref"}


def _norm_item(item):
    """Read one finding/gap defensively -- uploads are user supplied."""
    out = {
        "check": item.get("check") or "(unnamed check)",
        "resource": item.get("resource") or "",
        "severity": (item.get("severity") or "INFO").upper(),
        "detail": item.get("detail") or "",
        "ref": item.get("recommendation") or item.get("ref") or "",
    }
    extras = {k: v for k, v in item.items() if k not in _CORE_KEYS and v is not None and v != ""}
    if extras:
        out["raw"] = extras
    return out


def _res_str(val) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, dict):
        for k in ("id", "name", "arn", "resource"):
            if k in val and val[k] is not None:
                return str(val[k])
        return json.dumps(val, separators=(",", ":"))
    return str(val)


def load_data(path):
    """Build the in-memory report index for one report file."""
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)

    findings = raw.get("findings", [])
    gaps = raw.get("permission_gaps", [])
    scanned_resources = raw.get("scanned_resources", {})

    domains = {d: {"findings": [], "gaps": []} for d in DOMAIN_ORDER}
    domains["Other"] = {"findings": [], "gaps": []}

    for raw_item in findings:
        item = _norm_item(raw_item)
        domain = classify_domain(item["check"], is_gap=False)
        if domain not in domains:
            domain = "Other"
        domains[domain]["findings"].append(item)

    for raw_item in gaps:
        item = _norm_item(raw_item)
        domain = classify_domain(item["check"], is_gap=True)
        if domain not in domains:
            domain = "Defense Evasion"
        domains[domain]["gaps"].append(item)

    if not domains["Other"]["findings"] and not domains["Other"]["gaps"]:
        del domains["Other"]

    check_map = {}
    flat = []

    for domain in DOMAIN_ORDER + (["Other"] if "Other" in domains else []):
        if domain not in domains:
            continue
        d = domains[domain]
        mitre = MITRE.get(domain, "")
        by_check = {}
        order = []

        for item in d["findings"]:
            g = by_check.get(item["check"])
            if not g:
                check_id = f"d:{domain}:c{len(order)}"
                g = {
                    "id": check_id,
                    "check": item["check"],
                    "svc": classify_service(item["check"], item["resource"]),
                    "mitre": mitre,
                    "findings": [],
                    "resources": {},
                    "samples": [],
                    "count": 0,
                    "counts": {},
                    "worst": "INFO",
                    "sampleDetail": "",
                    "sampleRec": "",
                }
                by_check[item["check"]] = g
                order.append(g)
                check_map[check_id] = g

            g["findings"].append(item)
            g["count"] += 1
            if item["resource"]:
                g["resources"][item["resource"]] = True
            sev = item["severity"]
            g["counts"][sev] = g["counts"].get(sev, 0) + 1

        for g in order:
            for s in SEV_ORDER:
                if g["counts"].get(s, 0):
                    g["worst"] = s
                    break
            g["samples"] = list(g["resources"].keys())[:400]
            g["sampleDetail"] = g["findings"][0]["detail"] if g["findings"] else ""
            g["sampleRec"] = g["findings"][0]["ref"] if g["findings"] else ""
            hay = [g["check"], g["svc"]] + g["samples"]
            for f in g["findings"]:
                hay.append(f.get("detail", ""))
                hay.append(f.get("ref", ""))
            g["searchText"] = " ".join(hay).lower()

        d["checksList"] = order

        for g in order:
            for fi, f in enumerate(g["findings"]):
                svc = classify_service(f["check"], f["resource"])
                flat.append({
                    "i": len(flat),
                    "check": f["check"],
                    "checkId": g["id"],
                    "findingId": f"{g['id']}__f{fi}",
                    "domain": domain,
                    "severity": f["severity"],
                    "resource": f["resource"],
                    "detail": f["detail"],
                    "ref": f["ref"],
                    "svc": svc,
                    "mitre": mitre,
                    "gap": False,
                })

        for item in d.get("gaps", []):
            svc = classify_service(item["check"], item["resource"])
            flat.append({
                "i": len(flat),
                "check": item["check"],
                "checkId": "",
                "findingId": "",
                "domain": domain,
                "severity": item["severity"],
                "resource": item["resource"],
                "detail": item["detail"],
                "ref": item["ref"],
                "svc": svc,
                "mitre": mitre,
                "gap": True,
            })

    tot = {
        "total": 0, "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0,
        "gaps": len(gaps),
    }
    for f in flat:
        if not f["gap"]:
            tot["total"] += 1
            tot[f["severity"]] = tot.get(f["severity"], 0) + 1

    # Resource index: merge findings data with scanned_resources list
    resource_idx = {}
    for f in flat:
        if f["gap"] or not f["resource"]:
            continue
        name = f["resource"]
        if name not in resource_idx:
            resource_idx[name] = {
                "name": name, "cats": set(), "count": 0, "checks": set(),
                "worst": "INFO", "counts": {}, "findings": [],
            }
        r = resource_idx[name]
        r["count"] += 1
        r["checks"].add(f["check"])
        r["counts"][f["severity"]] = r["counts"].get(f["severity"], 0) + 1
        r["findings"].append(f)

    for r in resource_idx.values():
        for s in SEV_ORDER:
            if r["counts"].get(s, 0):
                r["worst"] = s
                break

    all_scanned = set()
    for cat, names in scanned_resources.items():
        if not isinstance(names, list):
            continue
        for raw_name in names:
            name = _res_str(raw_name)
            all_scanned.add(name)
            if name not in resource_idx:
                resource_idx[name] = {
                    "name": name, "cats": set(), "count": 0, "checks": set(),
                    "worst": "INFO", "counts": {}, "findings": [],
                }
            resource_idx[name]["cats"].add(cat)

    for r in resource_idx.values():
        r["cats"] = sorted(r["cats"])
        r["checks"] = sorted(r["checks"])

    linked = sum(1 for f in flat if not f["gap"] and f["resource"] in all_scanned)

    return {
        "raw": raw,
        "domains": domains,
        "flat": flat,
        "totals": tot,
        "check_map": check_map,
        "resource_idx": resource_idx,
        "scanned_resources": scanned_resources,
        "linked": linked,
        "resource_total": len(resource_idx),
    }


_DB_CACHE = {}
_DB_LOCK = threading.Lock()


NO_REPORT = "no report uploaded for this account yet - upload a JSON report or select a project"


def _resolve_project_arg(request: Request | None = None, project: str = "") -> str | None:
    p = (project or "").strip()
    if not p and request is not None:
        p = (request.query_params.get("project") or request.headers.get("x-project-id") or "").strip()
    return p or None


def get_db(user_id, project_id=None):
    """Report index for one user project, or None until they upload a report."""
    try:
        effective_pid = project_id or storage.get_active_project_id(user_id)
        path = storage.resolve_report(user_id, effective_pid)
    except storage.StorageError as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e))

    if path is None or effective_pid is None:
        invalidate_db(user_id, effective_pid)
        return None
    stat = path.stat()
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    cache_key = (user_id, effective_pid)

    with _DB_LOCK:
        hit = _DB_CACHE.get(cache_key)
        if hit and hit["key"] == key:
            return hit["db"]
        db = load_data(path)
        db["_project_id"] = effective_pid
        _DB_CACHE[cache_key] = {"key": key, "db": db}
        return db


def require_db(user_id, project_id=None):
    """Same as get_db but for endpoints that cannot answer without a report."""
    db = get_db(user_id, project_id=project_id)
    if db is None:
        raise HTTPException(status.HTTP_409_CONFLICT, NO_REPORT)
    return db


def invalidate_db(user_id, project_id=None):
    with _DB_LOCK:
        if project_id is None:
            dead = [k for k in _DB_CACHE if k[0] == user_id]
            for k in dead:
                _DB_CACHE.pop(k, None)
        else:
            _DB_CACHE.pop((user_id, project_id), None)


# ---------------------------------------------------------------------------
# Query engine (mirrors qengine.js logic)
# ---------------------------------------------------------------------------

SEV_EXACT_FIELDS = {"sev", "severity", "kind", "type", "gap", "mitre"}
QUERY_FIELDS = {
    "sev", "severity", "dom", "domain", "phase", "svc", "service",
    "res", "resource", "check", "txt", "text", "detail", "fix",
    "kind", "type", "gap", "mitre"
}


def get_field(rec, k):
    if k in ("sev", "severity"):
        return str(rec.get("severity", "")).lower()
    if k in ("dom", "domain", "phase"):
        return str(rec.get("domain", "")).lower()
    if k in ("svc", "service"):
        return str(rec.get("svc", "")).lower()
    if k in ("res", "resource"):
        return str(rec.get("resource", "")).lower()
    if k == "check":
        return str(rec.get("check", "")).lower()
    if k == "detail":
        return str(rec.get("detail", "")).lower()
    if k == "fix":
        return str(rec.get("ref", "")).lower()
    if k in ("kind", "type"):
        return "gap" if rec.get("gap") else "finding"
    if k == "gap":
        return "true" if rec.get("gap") else "false"
    if k == "mitre":
        return str(rec.get("mitre", "")).lower()
    return " ".join([
        str(rec.get("check", "")),
        str(rec.get("resource", "")),
        str(rec.get("detail", "")),
        str(rec.get("ref", "")),
        str(rec.get("svc", "")),
        str(rec.get("domain", "")),
        str(rec.get("severity", "")),
        "permission_gap" if rec.get("gap") else "finding",
    ]).lower()


def match_one(k, rec, val):
    v = get_field(rec, k)
    if k in SEV_EXACT_FIELDS:
        return v == val or v.startswith(val)
    return val in v


def eval_node(node, rec):
    if not node:
        return True
    t = node.get("t")
    if t == "clause":
        vals = [v.strip() for v in str(node.get("v", "")).lower().split(",") if v.strip()]
        return any(match_one(node["k"], rec, v) for v in vals) if vals else True
    if t == "word":
        return match_one("txt", rec, str(node.get("v", "")).lower())
    if t == "and":
        return eval_node(node.get("a"), rec) and eval_node(node.get("b"), rec)
    if t == "or":
        return eval_node(node.get("a"), rec) or eval_node(node.get("b"), rec)
    if t == "not":
        return not eval_node(node.get("a"), rec)
    return True


def tokenize(s):
    tokens, i = [], 0
    while i < len(s):
        c = s[i]
        if c in " \t\n\r":
            i += 1
            continue
        if c in "()":
            tokens.append({"t": "op", "v": c})
            i += 1
            continue
        if c == "|":
            tokens.append({"t": "op", "v": "|"})
            i += 1
            continue
        if c == "&":
            tokens.append({"t": "op", "v": "&"})
            i += 1
            continue
        if c in "!~":
            tokens.append({"t": "op", "v": "!"})
            i += 1
            continue
        buf, j = "", i
        while j < len(s):
            d = s[j]
            if re.match(r"[\s()|&]", d):
                break
            if d == '"':
                k = j + 1
                while k < len(s) and s[k] != '"':
                    k += 1
                if k >= len(s):
                    raise ValueError("unterminated quote — close it with \"")
                buf += s[j:k + 1]
                j = k + 1
                continue
            buf += d
            j += 1
        if j == i:
            i += 1
            continue
        i = j
        if len(buf) >= 2 and buf[0] == '"' and buf[-1] == '"':
            buf = buf[1:-1]
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*):(.*)$", buf)
        if m and m.group(1).lower() in QUERY_FIELDS:
            v = m.group(2)
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                v = v[1:-1]
            tokens.append({"t": "clause", "k": m.group(1).lower(), "v": v})
        else:
            tokens.append({"t": "word", "v": buf})
    return tokens


def parse_query(s):
    s = (s or "").strip()
    if not s:
        return None
    tokens = tokenize(s)
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def consume():
        t = peek()
        pos[0] += 1
        return t

    def is_kw(x, pat):
        return x and x["t"] == "word" and re.match(pat, x["v"], re.I)

    def unary():
        x = peek()
        if x and x["t"] == "op" and x["v"] == "!":
            consume()
            return {"t": "not", "a": unary()}
        if is_kw(x, r"^not$"):
            consume()
            return {"t": "not", "a": unary()}
        if not x:
            raise ValueError("unexpected end of query")
        if x["t"] == "op" and x["v"] == "(":
            consume()
            e = or_expr()
            if not peek() or peek()["v"] != ")":
                raise ValueError('missing ")"')
            consume()
            return e
        if x["t"] in ("clause", "word"):
            if is_kw(x, r"^(and|or)$"):
                raise ValueError(f'unexpected "{x["v"]}"')
            consume()
            return x
        raise ValueError(f'unexpected "{x["v"]}"')

    def and_expr():
        a = unary()
        while True:
            x = peek()
            if not x or (x["t"] == "op" and x["v"] in (")", "|")):
                break
            if is_kw(x, r"^or$"):
                break
            if x["t"] == "op" and x["v"] == "&":
                consume()
            elif is_kw(x, r"^and$"):
                consume()
            elif x["t"] == "op":
                break
            a = {"t": "and", "a": a, "b": unary()}
        return a

    def or_expr():
        a = and_expr()
        while True:
            x = peek()
            if x and x["t"] == "op" and x["v"] == "|":
                consume()
                a = {"t": "or", "a": a, "b": and_expr()}
                continue
            if is_kw(x, r"^or$"):
                consume()
                a = {"t": "or", "a": a, "b": and_expr()}
                continue
            break
        return a

    ast = or_expr()
    if pos[0] < len(tokens):
        raise ValueError(f'unexpected "{tokens[pos[0]]["v"]}"')
    return ast


def summarize_hits(hits):
    c = {s: 0 for s in SEV_ORDER}
    checks, phases, gaps = set(), set(), 0
    for h in hits:
        if h.get("gap"):
            gaps += 1
            c["INFO"] = c.get("INFO", 0) + 1
        else:
            c[h["severity"]] = c.get(h["severity"], 0) + 1
        if h.get("check"):
            checks.add(h["check"])
        if h.get("domain"):
            phases.add(h["domain"])
    return {
        "hits": len(hits), "sev": c, "checks": len(checks),
        "phases": len(phases), "gaps": gaps,
    }


# ---------------------------------------------------------------------------
# Attack-path graph (mirrors the Cytoscape graph in report_attack.html)
# ---------------------------------------------------------------------------

NODE_KINDS = {"attacker", "acct", "domain", "check", "finding"}
EDGE_KINDS = {"root", "acctDomain", "dc", "cf", "attackPath", "crossPath"}
GRAPH_LIMIT = 1000


def _clamp(value, default, maximum=GRAPH_LIMIT):
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return max(1, min(value, maximum))


def build_graph(db):
    """Materialise the attack-path graph for one report index (cached on it)."""
    cached = db.get("_graph")
    if cached is not None:
        return cached

    raw = db["raw"]
    profile = raw.get("profile") or "AWS Account"
    regions = raw.get("regions") or raw.get("region") or ""

    nodes = {}
    edges = []

    def add_node(node_id, kind, **extra):
        nodes[node_id] = {"id": node_id, "kind": kind, **extra}

    def add_edge(source, target, kind, **extra):
        edges.append({
            "id": f"e{len(edges)}", "source": source, "target": target,
            "kind": kind, **extra,
        })

    add_node("attacker", "attacker", label="ATTACKER")
    add_node(
        "acct", "acct",
        label=f"{profile}\n{regions}" if regions else profile,
        profile=profile, regions=regions,
    )
    add_edge("attacker", "acct", "root")

    domains = list(DOMAIN_ORDER)
    if "Other" in db["domains"]:
        domains.append("Other")

    for domain in domains:
        if domain not in db["domains"]:
            continue
        d = db["domains"][domain]
        dom_id = f"d:{domain}"
        counts, total = {}, 0
        for g in d.get("checksList", []):
            total += g["count"]
            for sev, n in g["counts"].items():
                counts[sev] = counts.get(sev, 0) + n
        worst = next((s for s in SEV_ORDER if counts.get(s, 0)), "INFO")
        add_node(
            dom_id, "domain", label=domain, domain=domain,
            mitre=MITRE.get(domain, ""), total=total, counts=counts,
            severity=worst, check_count=len(d.get("checksList", [])),
            gap_count=len(d.get("gaps", [])),
        )
        add_edge("acct", dom_id, "acctDomain", weight=min(total, 100))

        for g in d.get("checksList", []):
            cid = g["id"]
            add_node(
                cid, "check", label=g["check"], domain=domain,
                check=g["check"], count=g["count"], counts=g["counts"],
                severity=g["worst"], mitre=MITRE.get(domain, ""),
                samples=g["samples"][:20], service=g.get("svc", ""),
            )
            add_edge(dom_id, cid, "dc")
            for fi, f in enumerate(g["findings"]):
                fid = f"{cid}__f{fi}"
                add_node(
                    fid, "finding", label=f["resource"] or f["check"],
                    domain=domain, check=f["check"],
                    resource=f["resource"], severity=f["severity"],
                    detail=f["detail"], ref=f["ref"],
                    service=classify_service(f["check"], f["resource"]),
                    mitre=MITRE.get(domain, ""),
                )
                add_edge(cid, fid, "cf")

    if "d:Initial Access" in nodes:
        add_edge("attacker", "d:Initial Access", "attackPath", weight=10)
    for src, dst in MAIN_CHAIN:
        if f"d:{src}" in nodes and f"d:{dst}" in nodes:
            add_edge(f"d:{src}", f"d:{dst}", "attackPath", weight=5)
    for src, dst in CROSS_PATHS:
        if f"d:{src}" in nodes and f"d:{dst}" in nodes:
            add_edge(f"d:{src}", f"d:{dst}", "crossPath", weight=2)

    graph = {"nodes": nodes, "edges": edges}
    db["_graph"] = graph
    return graph


def _node_matches(node, kind, q, domain, severity, check, resource):
    if kind and node["kind"] != kind:
        return False
    if domain and node.get("domain", "").lower() != domain.lower():
        return False
    if severity:
        allowed = {s.strip().upper() for s in severity.split(",") if s.strip()}
        if node.get("severity", "").upper() not in allowed:
            return False
    if check and check.lower() not in node.get("check", "").lower():
        return False
    if resource and resource.lower() not in node.get("resource", "").lower():
        return False
    if q:
        hay = " ".join(str(node.get(k, "")) for k in (
            "id", "label", "domain", "check", "resource", "detail", "ref", "service"
        ))
        if q.lower() not in hay.lower():
            return False
    return True


def _graph_neighbors(graph, node_id, direction="both", depth=1, cap=500):
    """Return the induced subgraph of nodes within ``depth`` hops of ``node_id``."""
    nodes, edges = graph["nodes"], graph["edges"]
    if node_id not in nodes:
        return None
    depth = _clamp(depth, 1, 6)
    out_adj, in_adj = {}, {}
    for e in edges:
        out_adj.setdefault(e["source"], []).append(e["target"])
        in_adj.setdefault(e["target"], []).append(e["source"])

    seen = {node_id: 0}
    frontier = [node_id]
    for hop in range(1, depth + 1):
        nxt = []
        for cur in frontier:
            if len(seen) >= cap:
                break
            nbrs = []
            if direction in ("out", "both"):
                nbrs += out_adj.get(cur, [])
            if direction in ("in", "both"):
                nbrs += in_adj.get(cur, [])
            for nb in nbrs:
                if nb not in seen:
                    seen[nb] = hop
                    nxt.append(nb)
        frontier = nxt
        if not frontier or len(seen) >= cap:
            break

    keep = set(seen)
    return {
        "root": node_id,
        "direction": direction,
        "depth": depth,
        "truncated": len(seen) >= cap,
        "nodes": [nodes[n] for n in nodes if n in keep],
        "edges": [
            e for e in edges
            if e["source"] in keep and e["target"] in keep
        ],
    }


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

class RegisterBody(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=auth.MIN_PASSWORD, max_length=auth.MAX_PASSWORD)


class LoginBody(BaseModel):
    username: str = Field(..., max_length=64)
    password: str = Field(..., max_length=auth.MAX_PASSWORD)


class RefreshBody(BaseModel):
    refresh_token: str = Field(..., max_length=4096)


def _session(user, project_id=None):
    try:
        dataset = storage.describe(user["id"], project_id=project_id)
    except storage.StorageError:
        dataset = storage.describe(user["id"])
    return {
        "user": auth.public_user(user),
        "dataset": dataset,
        "projects": storage.list_projects(user["id"]),
    }


def _issue(user):
    tokens, refresh = auth.issue_tokens(user)
    auth.STORE.add_refresh(user, refresh)
    return {**tokens, **_session(user)}


@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
async def api_register(body: RegisterBody):
    try:
        user = auth.STORE.create_user(body.username, body.password)
    except ValueError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))
    except LookupError:
        raise HTTPException(status.HTTP_409_CONFLICT, "username already taken")
    return _issue(user)


@app.post("/api/auth/login")
async def api_login(body: LoginBody, request: Request):
    user = auth.login(body.username, body.password, auth.client_ip(request))
    return _issue(user)


@app.post("/api/auth/refresh")
async def api_refresh(body: RefreshBody):
    claims = auth.decode_token(body.refresh_token, expected_type="refresh")
    presented = hashlib.sha256(body.refresh_token.encode()).hexdigest()
    user = auth.STORE.consume_refresh(claims["sub"], claims["jti"], presented)
    if not user:
        raise auth.AuthError("refresh token is no longer valid")
    return _issue(user)


@app.post("/api/auth/logout")
async def api_logout(user=Depends(auth.get_current_user)):
    """Drop every refresh token for the user; the access token dies with its TTL."""
    auth.STORE.revoke_refresh(user["id"])
    return {"revoked": True}


@app.get("/api/auth/me")
async def api_me(request: Request, project: str = Query(""), user=Depends(auth.get_current_user)):
    return _session(user, project_id=_resolve_project_arg(request, project))


# ---------------------------------------------------------------------------
# API keys - long-lived credentials for the MCP server / scripts
# ---------------------------------------------------------------------------

class CreateKeyBody(BaseModel):
    name: str = Field("", max_length=64)
    expires_in: int = Field(0, ge=0, le=31_536_000)


@app.get("/api/keys")
async def api_keys_list(user=Depends(auth.get_current_user)):
    return {"keys": auth.KEYS.list_for(user["id"])}


@app.post("/api/keys", status_code=status.HTTP_201_CREATED)
async def api_keys_create(body: CreateKeyBody, user=Depends(auth.get_current_user)):
    created = auth.KEYS.create(user["id"], body.name, body.expires_in)
    return {
        **created,
        "hint": "Send it as 'Authorization: Bearer <key>' or 'X-API-Key: <key>' "
                "on any API call or MCP request (opencode.json -> mcp headers). "
                "The full key is shown only now.",
    }


@app.delete("/api/keys/{key_id}")
async def api_keys_revoke(key_id: str, user=Depends(auth.get_current_user)):
    if not auth.KEYS.revoke(user["id"], key_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "unknown api key")
    return {"revoked": True}


# ---------------------------------------------------------------------------
# Multi-project report management (/api/projects + /api/dataset)
# ---------------------------------------------------------------------------

class RenameProjectBody(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)


async def _upload(
    request: Request,
    user_id: str,
    project_name: str = "",
    project_id: str = "",
    activate: bool = True,
    overwrite: bool = False,
):
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > storage.MAX_UPLOAD_BYTES:
        raise HTTPException(
            413,
            f"file is larger than {storage.MAX_UPLOAD_BYTES // (1024 * 1024)} MB",
        )

    payload = await request.body()
    pname = (
        project_name
        or request.headers.get("x-project-name", "")
        or request.query_params.get("name", "")
    ).strip()
    pid = (project_id or request.query_params.get("project_id", "")).strip()
    try:
        meta = storage.save_report(
            user_id,
            payload,
            filename=request.headers.get("x-filename", ""),
            project_name=pname,
            project_id=pid,
            activate=activate,
            overwrite=overwrite,
        )
    except storage.StorageError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))

    invalidate_db(user_id, meta["id"])
    return {
        "saved": True,
        "meta": meta,
        "dataset": storage.describe(user_id, meta["id"] if activate else None),
        "projects": storage.list_projects(user_id),
    }


@app.get("/api/projects")
async def api_projects_list(user_id=Depends(auth.get_current_user_id)):
    projects = storage.list_projects(user_id)
    return {
        "projects": projects,
        "active_project_id": storage.get_active_project_id(user_id) or "",
        "total": len(projects),
    }


@app.post("/api/projects", status_code=status.HTTP_201_CREATED)
async def api_projects_upload(
    request: Request,
    name: str = Query(""),
    project_id: str = Query(""),
    activate: bool = Query(True),
    overwrite: bool = Query(False),
    user_id=Depends(auth.get_current_user_id),
):
    return await _upload(
        request, user_id,
        project_name=name, project_id=project_id,
        activate=activate, overwrite=overwrite,
    )


@app.post("/api/projects/{project_id}/select")
async def api_projects_select(project_id: str, user_id=Depends(auth.get_current_user_id)):
    try:
        dataset = storage.set_active_project(user_id, project_id)
    except storage.StorageError as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e))
    return {
        "active_project_id": dataset["project_id"],
        "dataset": dataset,
        "projects": storage.list_projects(user_id),
    }


@app.patch("/api/projects/{project_id}")
async def api_projects_rename(
    project_id: str,
    body: RenameProjectBody,
    user_id=Depends(auth.get_current_user_id),
):
    try:
        dataset = storage.rename_project(user_id, project_id, body.name)
    except storage.StorageError as e:
        code = status.HTTP_404_NOT_FOUND if "unknown project" in str(e) else status.HTTP_400_BAD_REQUEST
        raise HTTPException(code, str(e))
    return {"dataset": dataset, "projects": storage.list_projects(user_id)}


@app.delete("/api/projects/{project_id}")
async def api_projects_delete(project_id: str, user_id=Depends(auth.get_current_user_id)):
    try:
        removed = storage.delete_report(user_id, project_id)
    except storage.StorageError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e))
    if not removed:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown project: {project_id}")
    invalidate_db(user_id, project_id)
    return {
        "deleted": True,
        "project_id": project_id,
        "active_project_id": storage.get_active_project_id(user_id) or "",
        "dataset": storage.describe(user_id),
        "projects": storage.list_projects(user_id),
    }


@app.get("/api/projects/{project_id}/download")
async def api_projects_download(project_id: str, user_id=Depends(auth.get_current_user_id)):
    try:
        path = storage.resolve_report(user_id, project_id)
        info = storage.describe(user_id, project_id) if path else None
    except storage.StorageError as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e))
    if path is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, NO_REPORT)
    dl_name = (info or {}).get("filename") or f"{project_id}.json"
    return FileResponse(path, media_type="application/json", filename=dl_name)


@app.get("/api/dataset")
async def api_dataset_info(
    request: Request, project: str = Query(""), user_id=Depends(auth.get_current_user_id)
):
    pid = _resolve_project_arg(request, project)
    try:
        info = storage.describe(user_id, project_id=pid)
    except storage.StorageError as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e))
    return {**info, "projects": storage.list_projects(user_id)}


@app.post("/api/dataset")
async def api_dataset_upload(
    request: Request,
    project: str = Query(""),
    name: str = Query(""),
    replace: bool = Query(False),
    user_id=Depends(auth.get_current_user_id),
):
    """Upload a JSON report (creates a new project unless replace=true or project id given)."""
    pid = _resolve_project_arg(request, project) or ""
    if replace and not pid:
        pid = storage.get_active_project_id(user_id) or ""
    return await _upload(
        request, user_id,
        project_name=name, project_id=pid,
        activate=True, overwrite=bool(pid or replace),
    )


@app.put("/api/dataset")
async def api_dataset_replace(
    request: Request,
    project: str = Query(""),
    name: str = Query(""),
    user_id=Depends(auth.get_current_user_id),
):
    pid = _resolve_project_arg(request, project) or storage.get_active_project_id(user_id) or ""
    return await _upload(
        request, user_id,
        project_name=name, project_id=pid,
        activate=True, overwrite=True,
    )


@app.delete("/api/dataset")
async def api_dataset_delete(
    request: Request, project: str = Query(""), user_id=Depends(auth.get_current_user_id)
):
    pid = _resolve_project_arg(request, project)
    try:
        removed = storage.delete_report(user_id, project_id=pid)
    except storage.StorageError as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e))
    invalidate_db(user_id, pid)
    return {
        "deleted": removed,
        "dataset": storage.describe(user_id),
        "projects": storage.list_projects(user_id),
    }


@app.get("/api/dataset/download")
async def api_dataset_download(
    request: Request, project: str = Query(""), user_id=Depends(auth.get_current_user_id)
):
    pid = _resolve_project_arg(request, project)
    try:
        path = storage.resolve_report(user_id, project_id=pid)
        info = storage.describe(user_id, project_id=pid) if path else None
    except storage.StorageError as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(e))
    if path is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, NO_REPORT)
    dl_name = (info or {}).get("filename") or path.name
    return FileResponse(path, media_type="application/json", filename=dl_name)


# ---------------------------------------------------------------------------
# API routes (all report data is scoped to the authenticated user & project)
# ---------------------------------------------------------------------------

@app.get("/api/health")
async def api_health():
    return {"status": "ok"}


@app.get("/api/meta")
async def api_meta(
    request: Request, project: str = Query(""), user_id=Depends(auth.get_current_user_id)
):
    pid = _resolve_project_arg(request, project)
    db = get_db(user_id, project_id=pid)
    projects = storage.list_projects(user_id)
    if db is None:
        return {
            "available": False,
            "project_id": "",
            "project_name": "",
            "profile": "", "regions": "", "generated_at": "",
            "domains": [],
            "totals": {"total": 0, **{s: 0 for s in SEV_ORDER}, "gaps": 0},
            "summary": {}, "scanned_resources": [],
            "findings_linked": 0, "resource_total": 0,
            "dataset": storage.describe(user_id),
            "projects": projects,
        }

    active_pid = db.get("_project_id") or storage.get_active_project_id(user_id)
    dataset = storage.describe(user_id, project_id=active_pid)

    domains_list = []
    for domain in DOMAIN_ORDER + (["Other"] if "Other" in db["domains"] else []):
        if domain not in db["domains"]:
            continue
        d = db["domains"][domain]
        counts: dict = {}
        total = 0
        for g in d.get("checksList", []):
            total += g["count"]
            for s, n in g["counts"].items():
                counts[s] = counts.get(s, 0) + n
        worst = next((s for s in SEV_ORDER if counts.get(s, 0)), "INFO")

        checks_list = [
            {
                "id": g["id"], "check": g["check"], "svc": g["svc"],
                "count": g["count"], "worst": g["worst"],
                "counts": g["counts"],
                "samples": g["samples"][:20],
                "searchText": g["searchText"][:500],
                "sampleDetail": g["sampleDetail"],
                "sampleRec": g["sampleRec"],
            }
            for g in d.get("checksList", [])
        ]
        gap_list = [
            {"check": gp["check"], "resource": gp["resource"],
             "severity": gp["severity"], "detail": gp["detail"], "ref": gp["ref"]}
            for gp in d.get("gaps", [])
        ]
        domains_list.append({
            "domain": domain, "mitre": MITRE.get(domain, ""),
            "findings": total, "worst": worst,
            "counts": counts, "checks": checks_list, "gapList": gap_list,
        })

    raw = db["raw"]
    scanned_resources_list = [
        {"cat": cat, "n": len(names) if isinstance(names, list) else int(names)}
        for cat, names in db["scanned_resources"].items()
    ]
    return {
        "available": True,
        "project_id": dataset.get("project_id", ""),
        "project_name": dataset.get("name", ""),
        "profile": raw.get("profile") or dataset.get("name") or "AWS Account",
        "regions": raw.get("regions") or raw.get("region") or "",
        "generated_at": raw.get("generated_at", ""),
        "domains": domains_list,
        "totals": db["totals"],
        "summary": raw.get("summary", {}),
        "scanned_resources": scanned_resources_list,
        "findings_linked": db["linked"],
        "resource_total": db["resource_total"],
        "dataset": dataset,
        "projects": projects,
    }


@app.get("/api/checks")
async def api_checks(
    request: Request, id: str = Query(...), project: str = Query(""),
    user_id=Depends(auth.get_current_user_id)
):
    db = require_db(user_id, project_id=_resolve_project_arg(request, project))
    g = db["check_map"].get(id)
    if not g:
        return {"findings": []}
    rows = []
    for f in g["findings"]:
        item = {
            "check": f["check"], "resource": f["resource"],
            "severity": f["severity"], "detail": f["detail"], "ref": f["ref"],
        }
        if "raw" in f:
            item["raw"] = f["raw"]
        rows.append(item)
    return {"findings": rows}


@app.get("/api/checks/list")
async def api_checks_list(
    request: Request,
    project: str = Query(""),
    domain: str = Query(""),
    severity: str = Query(""),
    q: str = Query(""),
    sort: str = Query("severity"),
    limit: int = Query(100),
    offset: int = Query(0),
    user_id=Depends(auth.get_current_user_id),
):
    db = require_db(user_id, project_id=_resolve_project_arg(request, project))
    sev_set = {s.strip().upper() for s in severity.split(",") if s.strip()} if severity else set()
    q_low = (q or "").strip().lower()
    rows = []
    for dom_name in DOMAIN_ORDER + (["Other"] if "Other" in db["domains"] else []):
        if dom_name not in db["domains"]:
            continue
        if domain and dom_name.lower() != domain.lower():
            continue
        for g in db["domains"][dom_name].get("checksList", []):
            if sev_set and not any(g["counts"].get(s, 0) > 0 for s in sev_set):
                continue
            if q_low and q_low not in g["searchText"] and q_low not in g["check"].lower():
                continue
            rows.append({
                "id": g["id"],
                "check": g["check"],
                "domain": dom_name,
                "mitre": g["mitre"],
                "svc": g["svc"],
                "worst": g["worst"],
                "count": g["count"],
                "counts": g["counts"],
                "unique_resources": len(g["resources"]),
                "sample_resources": g["samples"][:10],
                "sample_detail": g["sampleDetail"][:300],
                "recommendation": g["sampleRec"][:400],
            })
    if sort == "count":
        rows.sort(key=lambda r: (-r["count"], SEV_ORDER.index(r["worst"]) if r["worst"] in SEV_ORDER else 99, r["check"]))
    elif sort == "check":
        rows.sort(key=lambda r: r["check"].lower())
    else:
        rows.sort(key=lambda r: (SEV_ORDER.index(r["worst"]) if r["worst"] in SEV_ORDER else 99, -r["count"], r["check"]))
    limit = _clamp(limit, 100)
    offset = max(0, int(offset or 0))
    return {
        "rows": rows[offset:offset + limit],
        "total": len(rows),
        "limit": limit,
        "offset": offset,
    }


class QueryBody(BaseModel):
    q: str = ""
    limit: int = 400
    project: str = ""


@app.post("/api/query")
async def api_query(
    request: Request, body: QueryBody, user_id=Depends(auth.get_current_user_id)
):
    db = require_db(user_id, project_id=_resolve_project_arg(request, body.project))
    t0 = time.time()
    try:
        ast = parse_query(body.q)
    except ValueError as e:
        return {"error": str(e)}
    if not ast:
        return {
            "rows": [], "total": 0, "ms": 0,
            "summary": summarize_hits([]), "checkIds": [], "findingIds": [],
        }

    hits = [r for r in db["flat"] if eval_node(ast, r)]
    lim = _clamp(body.limit, 400)
    rows = hits[:lim]
    check_ids = list(dict.fromkeys(h["checkId"] for h in hits if h["checkId"]))
    finding_ids = [h["findingId"] for h in rows if h.get("findingId")]
    return {
        "rows": rows, "total": len(hits),
        "ms": round((time.time() - t0) * 1000),
        "summary": summarize_hits(hits),
        "checkIds": check_ids, "findingIds": finding_ids,
    }


@app.get("/api/resources")
async def api_resources(
    request: Request,
    project: str = Query(""),
    q: str = Query(""), cat: str = Query(""),
    only: str = Query(""), limit: int = Query(150), offset: int = Query(0),
    user_id=Depends(auth.get_current_user_id),
):
    db = require_db(user_id, project_id=_resolve_project_arg(request, project))
    q_low, cat_low = q.lower(), cat.lower()
    only_with = only == "1"
    rows = []
    for name, r in db["resource_idx"].items():
        if q_low and q_low not in name.lower():
            continue
        if cat_low and not any(cat_low in c.lower() for c in r["cats"]):
            continue
        if only_with and not r["count"]:
            continue
        rows.append({
            "name": name,
            "cat": r["cats"][0] if r["cats"] else "",
            "cats": r["cats"],
            "count": r["count"],
            "worst": r["worst"],
            "counts": r["counts"],
            "checks": r["checks"][:5],
        })
    rows.sort(key=lambda r: (-r["count"], SEV_ORDER.index(r["worst"]) if r["worst"] in SEV_ORDER else 99, r["name"]))
    idx = db["resource_idx"]
    with_findings = sum(1 for rv in idx.values() if rv["count"])
    limit = _clamp(limit, 150)
    offset = max(0, int(offset or 0))
    return {
        "rows": rows[offset:offset + limit],
        "total": len(rows),
        "index_total": len(idx),
        "with_findings": with_findings,
        "linked": db["linked"],
    }


@app.get("/api/resource")
async def api_resource_detail(
    request: Request,
    name: str = Query(...),
    project: str = Query(""),
    user_id=Depends(auth.get_current_user_id),
):
    db = require_db(user_id, project_id=_resolve_project_arg(request, project))
    r = db["resource_idx"].get(name)
    if r is None:
        # Case-insensitive fallback
        low = name.lower()
        for k, v in db["resource_idx"].items():
            if k.lower() == low:
                r = v
                break
    if r is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown resource: {name}")
    findings = sorted(
        r["findings"],
        key=lambda f: (SEV_ORDER.index(f["severity"]) if f["severity"] in SEV_ORDER else 99, f["check"]),
    )
    return {
        "name": r["name"],
        "cats": r["cats"],
        "count": r["count"],
        "worst": r["worst"],
        "counts": r["counts"],
        "checks": r["checks"],
        "findings": findings,
    }


@app.get("/api/findings")
async def api_findings(
    request: Request,
    project: str = Query(""),
    q: str = Query(""), dom: str = Query(""), sev: str = Query(""),
    gap: str = Query(""), sort: str = Query("severity"),
    dir: int = Query(1), limit: int = Query(100), offset: int = Query(0),
    user_id=Depends(auth.get_current_user_id),
):
    db = require_db(user_id, project_id=_resolve_project_arg(request, project))
    t0 = time.time()
    try:
        ast = parse_query(q) if q else None
    except ValueError as e:
        return {"error": str(e), "rows": [], "total": 0, "ms": 0}

    sev_set = {s.strip().upper() for s in sev.split(",") if s.strip()} if sev else set()
    rows = []
    for r in db["flat"]:
        if ast and not eval_node(ast, r):
            continue
        if dom and r["domain"].lower() != dom.lower():
            continue
        if sev_set and r["severity"] not in sev_set:
            continue
        if gap == "f" and r["gap"]:
            continue
        if gap == "g" and not r["gap"]:
            continue
        rows.append(r)

    reverse = dir < 0
    if sort == "domain":
        rows.sort(key=lambda r: (r["domain"].lower(), SEV_ORDER.index(r["severity"]) if r["severity"] in SEV_ORDER else 99), reverse=reverse)
    elif sort == "check":
        rows.sort(key=lambda r: (r["check"].lower(), r["resource"].lower()), reverse=reverse)
    elif sort == "svc":
        rows.sort(key=lambda r: (r["svc"].lower(), SEV_ORDER.index(r["severity"]) if r["severity"] in SEV_ORDER else 99), reverse=reverse)
    elif sort == "resource":
        rows.sort(key=lambda r: (r["resource"].lower(), r["check"].lower()), reverse=reverse)
    else:
        rows.sort(key=lambda r: (
            (SEV_ORDER.index(r["severity"]) if r["severity"] in SEV_ORDER else 99) * (1 if not reverse else -1),
            r["check"],
            r["resource"],
        ))

    limit = _clamp(limit, 100, maximum=5000)
    offset = max(0, int(offset or 0))
    return {
        "rows": rows[offset:offset + limit],
        "total": len(rows),
        "ms": round((time.time() - t0) * 1000),
    }


# ---------------------------------------------------------------------------
# Attack-path graph API
# ---------------------------------------------------------------------------

def _brief(node):
    return {k: node.get(k) for k in (
        "id", "kind", "label", "severity", "domain", "check", "resource", "mitre", "service"
    )}


@app.get("/api/graph/stats")
async def api_graph_stats(
    request: Request, project: str = Query(""), user_id=Depends(auth.get_current_user_id)
):
    graph = build_graph(require_db(user_id, project_id=_resolve_project_arg(request, project)))
    by_kind, by_sev, by_edge_kind = {}, {}, {}
    for n in graph["nodes"].values():
        by_kind[n["kind"]] = by_kind.get(n["kind"], 0) + 1
        sev = n.get("severity")
        if sev:
            by_sev[sev] = by_sev.get(sev, 0) + 1
    for e in graph["edges"]:
        by_edge_kind[e["kind"]] = by_edge_kind.get(e["kind"], 0) + 1

    domains = [
        {"id": n["id"], "domain": n["domain"], "mitre": n["mitre"],
         "total": n["total"], "severity": n["severity"],
         "counts": n["counts"], "check_count": n["check_count"],
         "gap_count": n["gap_count"]}
        for n in graph["nodes"].values() if n["kind"] == "domain"
    ]
    return {
        "node_total": len(graph["nodes"]),
        "edge_total": len(graph["edges"]),
        "by_kind": by_kind,
        "by_severity": by_sev,
        "by_edge_kind": by_edge_kind,
        "domains": domains,
        "attack_chain": MAIN_CHAIN,
        "cross_paths": CROSS_PATHS,
        "mitre": MITRE,
    }


@app.get("/api/graph/nodes")
async def api_graph_nodes(
    request: Request, project: str = Query(""),
    kind: str = Query(""), q: str = Query(""), domain: str = Query(""),
    severity: str = Query(""), check: str = Query(""), resource: str = Query(""),
    limit: int = Query(100), offset: int = Query(0),
    user_id=Depends(auth.get_current_user_id),
):
    if kind and kind not in NODE_KINDS:
        raise HTTPException(400, f"kind must be one of {sorted(NODE_KINDS)}")
    graph = build_graph(require_db(user_id, project_id=_resolve_project_arg(request, project)))
    rows = [
        n for n in graph["nodes"].values()
        if _node_matches(n, kind, q, domain, severity, check, resource)
    ]
    limit, offset = _clamp(limit, 100), max(0, int(offset or 0))
    return {
        "rows": rows[offset:offset + limit], "total": len(rows),
        "kind": kind, "limit": limit, "offset": offset,
    }


@app.get("/api/graph/node")
async def api_graph_node(
    request: Request, project: str = Query(""),
    id: str = Query(...), user_id=Depends(auth.get_current_user_id),
):
    graph = build_graph(require_db(user_id, project_id=_resolve_project_arg(request, project)))
    node = graph["nodes"].get(id)
    if node is None:
        raise HTTPException(404, f"unknown graph node: {id}")
    incoming = [e for e in graph["edges"] if e["target"] == id]
    outgoing = [e for e in graph["edges"] if e["source"] == id]
    return {
        "node": node,
        "incoming": incoming,
        "outgoing": outgoing,
        "incoming_nodes": [_brief(graph["nodes"][e["source"]]) for e in incoming],
        "outgoing_nodes": [_brief(graph["nodes"][e["target"]]) for e in outgoing],
    }


@app.get("/api/graph/edges")
async def api_graph_edges(
    request: Request, project: str = Query(""),
    kind: str = Query(""), source: str = Query(""), target: str = Query(""),
    limit: int = Query(100), offset: int = Query(0),
    user_id=Depends(auth.get_current_user_id),
):
    if kind and kind not in EDGE_KINDS:
        raise HTTPException(400, f"kind must be one of {sorted(EDGE_KINDS)}")
    graph = build_graph(require_db(user_id, project_id=_resolve_project_arg(request, project)))
    rows = [
        e for e in graph["edges"]
        if (not kind or e["kind"] == kind)
        and (not source or e["source"] == source)
        and (not target or e["target"] == target)
    ]
    limit, offset = _clamp(limit, 100), max(0, int(offset or 0))
    return {
        "rows": rows[offset:offset + limit], "total": len(rows),
        "limit": limit, "offset": offset,
    }


@app.get("/api/graph/neighbors")
async def api_graph_neighbors(
    request: Request, project: str = Query(""),
    id: str = Query(...), direction: str = Query("both"),
    depth: int = Query(1), user_id=Depends(auth.get_current_user_id),
):
    direction = (direction or "both").lower()
    if direction not in ("both", "in", "out"):
        raise HTTPException(400, "direction must be 'in', 'out' or 'both'")
    graph = build_graph(require_db(user_id, project_id=_resolve_project_arg(request, project)))
    result = _graph_neighbors(graph, id, direction, depth)
    if result is None:
        raise HTTPException(404, f"unknown graph node: {id}")
    return result


@app.get("/api/graph/search")
async def api_graph_search(
    request: Request, project: str = Query(""),
    q: str = Query(...), kind: str = Query(""), domain: str = Query(""),
    severity: str = Query(""), limit: int = Query(100),
    user_id=Depends(auth.get_current_user_id),
):
    if kind and kind not in NODE_KINDS:
        raise HTTPException(400, f"kind must be one of {sorted(NODE_KINDS)}")
    graph = build_graph(require_db(user_id, project_id=_resolve_project_arg(request, project)))
    matches = [
        n for n in graph["nodes"].values()
        if _node_matches(n, kind, q, domain, severity, "", "")
    ]
    limit = _clamp(limit, 100)
    out_nodes = matches[:limit]
    ids = {n["id"] for n in out_nodes}
    edges = [
        e for e in graph["edges"]
        if e["source"] in ids and e["target"] in ids
    ][:2000]
    by_kind = {}
    for n in matches:
        by_kind[n["kind"]] = by_kind.get(n["kind"], 0) + 1
    return {
        "query": q, "total": len(matches), "by_kind": by_kind,
        "nodes": out_nodes, "edges": edges,
    }


@app.get("/api/graph/query")
async def api_graph_query(
    request: Request, project: str = Query(""),
    q: str = Query(""), kind: str = Query(""), domain: str = Query(""),
    severity: str = Query(""), check: str = Query(""), resource: str = Query(""),
    limit: int = Query(100), include_edges: bool = Query(True),
    user_id=Depends(auth.get_current_user_id),
):
    if kind and kind not in NODE_KINDS:
        raise HTTPException(400, f"kind must be one of {sorted(NODE_KINDS)}")
    graph = build_graph(require_db(user_id, project_id=_resolve_project_arg(request, project)))
    matches = [
        n for n in graph["nodes"].values()
        if _node_matches(n, kind, q, domain, severity, check, resource)
    ]
    by_kind, by_sev = {}, {}
    for n in matches:
        by_kind[n["kind"]] = by_kind.get(n["kind"], 0) + 1
        sev = n.get("severity")
        if sev:
            by_sev[sev] = by_sev.get(sev, 0) + 1
    limit = _clamp(limit, 100)
    out_nodes = matches[:limit]
    edges = []
    if include_edges:
        ids = {n["id"] for n in out_nodes}
        edges = [
            e for e in graph["edges"]
            if e["source"] in ids or e["target"] in ids
        ][:2000]
    return {
        "query": q, "kind": kind, "domain": domain, "severity": severity,
        "check": check, "resource": resource,
        "total": len(matches), "by_kind": by_kind, "by_severity": by_sev,
        "nodes": out_nodes, "edges": edges,
    }


def _resolve_graph_node_id(nodes: dict, raw_id: str) -> str:
    nid = (raw_id or "").strip()
    if nid in nodes:
        return nid
    if f"d:{nid}" in nodes:
        return f"d:{nid}"
    # Case-insensitive fallback for domain names
    low = nid.lower()
    for k, v in nodes.items():
        if v.get("kind") == "domain" and v.get("domain", "").lower() == low:
            return k
    return nid


@app.get("/api/graph/paths")
async def api_graph_paths(
    request: Request, project: str = Query(""),
    target: str = Query(...), source: str = Query("attacker"),
    max_depth: int = Query(12), max_paths: int = Query(50),
    include_acct_shortcuts: bool = Query(False),
    user_id=Depends(auth.get_current_user_id),
):
    graph = build_graph(require_db(user_id, project_id=_resolve_project_arg(request, project)))
    nodes = graph["nodes"]
    source_id = _resolve_graph_node_id(nodes, source)
    target_id = _resolve_graph_node_id(nodes, target)
    for raw_val, resolved in ((source, source_id), (target, target_id)):
        if resolved not in nodes:
            raise HTTPException(404, f"unknown graph node: {raw_val}")
    max_depth = _clamp(max_depth, 12, 20)
    max_paths = _clamp(max_paths, 50, 200)

    skip_acct = (
        not include_acct_shortcuts
        and source_id == "attacker"
        and target_id != "acct"
    )
    out_adj = {}
    for e in graph["edges"]:
        if skip_acct and e["kind"] in ("root", "acctDomain"):
            continue
        out_adj.setdefault(e["source"], []).append((e["target"], e["kind"]))

    # BFS over simple paths returns shortest attack chains first and caps work
    paths = []
    queue = deque([([source_id], [])])
    expansions = 0
    max_expansions = 20_000
    while queue and len(paths) < max_paths and expansions < max_expansions:
        path, kinds = queue.popleft()
        cur = path[-1]
        if cur == target_id:
            paths.append((path, kinds))
            continue
        if len(path) - 1 >= max_depth:
            continue
        expansions += 1
        visited = set(path)
        for nxt, ek in out_adj.get(cur, []):
            if nxt in visited:
                continue
            queue.append((path + [nxt], kinds + [ek]))

    rows = [{
        "length": len(p) - 1,
        "nodes": [_brief(nodes[n]) for n in p],
        "edge_kinds": k,
        "ids": p,
    } for p, k in paths[:max_paths]]
    return {
        "source": source_id, "target": target_id, "paths": rows,
        "total": len(rows), "max_depth": max_depth,
        "truncated": len(paths) >= max_paths or expansions >= max_expansions,
    }


_SEV_WEIGHT = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def _phase_checks_matching(db, domain: str, allowed_sevs: set[str], resource: str, service: str):
    d = db["domains"].get(domain)
    if not d:
        return []
    res_low = (resource or "").strip().lower()
    svc_low = (service or "").strip().lower()
    out = []
    for g in d.get("checksList", []):
        if svc_low and g.get("svc", "").lower() != svc_low:
            continue
        if allowed_sevs and not any(g["counts"].get(s, 0) > 0 for s in allowed_sevs):
            continue
        matching_res = g["samples"]
        if res_low:
            matching_res = [r for r in g["resources"] if res_low in r.lower()]
            if not matching_res:
                continue
        out.append((g, matching_res))
    out.sort(
        key=lambda pair: (
            SEV_ORDER.index(pair[0]["worst"]) if pair[0]["worst"] in SEV_ORDER else 99,
            -pair[0]["count"],
            pair[0]["check"],
        )
    )
    return out


def _compute_pivots(db, min_phases=1, min_findings=2, severity="", q="", limit=50):
    allowed_sevs = {s.strip().upper() for s in severity.split(",") if s.strip()} if severity else set()
    q_low = (q or "").strip().lower()
    pivots = []
    for name, r in db["resource_idx"].items():
        if name.lower() == "account":
            continue
        if q_low and q_low not in name.lower() and not any(q_low in c.lower() for c in r["cats"]):
            continue
        findings = r.get("findings", [])
        if allowed_sevs:
            findings = [f for f in findings if f["severity"] in allowed_sevs]
        if not findings:
            continue
        phases_set = {f["domain"] for f in findings if f.get("domain")}
        phases = [d for d in DOMAIN_ORDER if d in phases_set]
        if "Other" in phases_set:
            phases.append("Other")
        if len(phases) < min_phases or len(findings) < min_findings:
            continue
        counts = {}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        worst = next((s for s in SEV_ORDER if counts.get(s, 0)), "INFO")
        checks = []
        seen_chk = set()
        for f in sorted(
            findings,
            key=lambda x: (SEV_ORDER.index(x["severity"]) if x["severity"] in SEV_ORDER else 99, x["check"]),
        ):
            key = (f["checkId"], f["check"])
            if key in seen_chk:
                continue
            seen_chk.add(key)
            checks.append({
                "check_id": f["checkId"],
                "finding_id": f["findingId"],
                "check": f["check"],
                "domain": f["domain"],
                "mitre": f["mitre"],
                "svc": f["svc"],
                "severity": f["severity"],
                "detail": f["detail"][:240],
                "ref": f["ref"][:240],
            })
        pivots.append({
            "resource": name,
            "cats": r["cats"],
            "phases": phases,
            "mitre_tactics": [MITRE[p] for p in phases if p in MITRE],
            "phase_count": len(phases),
            "finding_count": len(findings),
            "worst_severity": worst,
            "counts": counts,
            "checks": checks[:15],
        })
    pivots.sort(
        key=lambda x: (
            -x["phase_count"],
            SEV_ORDER.index(x["worst_severity"]) if x["worst_severity"] in SEV_ORDER else 99,
            -x["finding_count"],
            x["resource"],
        )
    )
    return pivots[:limit]


@app.get("/api/graph/pivots")
async def api_graph_pivots(
    request: Request,
    project: str = Query(""),
    min_phases: int = Query(1),
    min_findings: int = Query(2),
    severity: str = Query(""),
    q: str = Query(""),
    limit: int = Query(30),
    user_id=Depends(auth.get_current_user_id),
):
    db = require_db(user_id, project_id=_resolve_project_arg(request, project))
    lim = _clamp(limit, 30, 200)
    rows = _compute_pivots(
        db,
        min_phases=max(1, int(min_phases or 1)),
        min_findings=max(1, int(min_findings or 1)),
        severity=severity,
        q=q,
        limit=lim,
    )
    return {"total": len(rows), "pivots": rows}


@app.get("/api/graph/build-paths")
async def api_graph_build_paths(
    request: Request,
    project: str = Query(""),
    source_phase: str = Query("Initial Access"),
    target_phase: str = Query(""),
    min_severity: str = Query("LOW"),
    resource: str = Query(""),
    service: str = Query(""),
    max_paths: int = Query(8),
    user_id=Depends(auth.get_current_user_id),
):
    db = require_db(user_id, project_id=_resolve_project_arg(request, project))
    min_sev = (min_severity or "LOW").strip().upper()
    if min_sev not in SEV_ORDER:
        raise HTTPException(400, f"min_severity must be one of {SEV_ORDER}")
    allowed_sevs = set(SEV_ORDER[: SEV_ORDER.index(min_sev) + 1])

    # Determine matching checks per MITRE phase
    phase_checks: dict[str, list] = {}
    phase_res_sets: dict[str, set[str]] = {}
    for dom in DOMAIN_ORDER:
        matches = _phase_checks_matching(db, dom, allowed_sevs, resource, service)
        if matches:
            phase_checks[dom] = matches
            rset: set[str] = set()
            for g, mres in matches:
                for rv in mres:
                    if rv and rv.lower() != "account":
                        rset.add(rv)
            phase_res_sets[dom] = rset

    # Fallback: if strict min_severity filtered out everything, relax to all severities
    if not phase_checks and min_sev != "INFO":
        allowed_sevs = set(SEV_ORDER)
        for dom in DOMAIN_ORDER:
            matches = _phase_checks_matching(db, dom, allowed_sevs, resource, service)
            if matches:
                phase_checks[dom] = matches
                phase_res_sets[dom] = {
                    rv for _, mres in matches for rv in mres if rv and rv.lower() != "account"
                }

    # Build phase adjacency from MAIN_CHAIN + CROSS_PATHS across all populated phases
    # (allow bridging across empty intermediate phases along DOMAIN_ORDER so chains don't break)
    adj: dict[str, list[tuple[str, str]]] = {}
    for s, t in MAIN_CHAIN:
        if s in phase_checks and t in phase_checks:
            adj.setdefault(s, []).append((t, "attackPath"))
    for s, t in CROSS_PATHS:
        if s in phase_checks and t in phase_checks:
            adj.setdefault(s, []).append((t, "crossPath"))

    # Bridge gaps when an intermediate phase has 0 matching findings
    populated = [d for d in DOMAIN_ORDER if d in phase_checks]
    for i in range(len(populated) - 1):
        s, t = populated[i], populated[i + 1]
        if not any(dst == t for dst, _ in adj.get(s, [])):
            adj.setdefault(s, []).append((t, "attackPath"))

    start_phase = source_phase.strip() if source_phase.strip() in phase_checks else (populated[0] if populated else "")
    if target_phase.strip():
        goals = [target_phase.strip()] if target_phase.strip() in phase_checks else []
    else:
        # Prefer high-impact destination phases
        preferred = [d for d in ("Impact & Persistence", "Data Exfiltration", "Lateral Movement", "Privilege Escalation") if d in phase_checks]
        goals = preferred[:3] if preferred else (populated[-1:] if populated else [])

    raw_chains: list[tuple[list[str], list[str]]] = []
    if start_phase and goals:
        goal_set = set(goals)
        q_bfs = deque([([start_phase], [])])
        while q_bfs and len(raw_chains) < 60:
            chain, ekinds = q_bfs.popleft()
            cur = chain[-1]
            if cur in goal_set and (len(chain) > 1 or cur == start_phase):
                raw_chains.append((chain, ekinds))
                if len(chain) >= 3:
                    continue
            for nxt, ek in adj.get(cur, []):
                if nxt not in chain:
                    q_bfs.append((chain + [nxt], ekinds + [ek]))

    # Deduplicate and score synthesized attack paths
    seen_chains: set[tuple[str, ...]] = set()
    built = []
    for chain, ekinds in raw_chains:
        key = tuple(chain)
        if key in seen_chains:
            continue
        seen_chains.add(key)

        steps = []
        total_score = 0
        worst_idx = len(SEV_ORDER) - 1
        for idx, dom in enumerate(chain):
            matches = phase_checks[dom]
            top_checks = []
            for g, mres in matches[:3]:
                w_idx = SEV_ORDER.index(g["worst"]) if g["worst"] in SEV_ORDER else 4
                if w_idx < worst_idx:
                    worst_idx = w_idx
                total_score += _SEV_WEIGHT.get(g["worst"], 0) * min(g["count"], 5)
                top_checks.append({
                    "check_id": g["id"],
                    "check": g["check"],
                    "svc": g["svc"],
                    "worst": g["worst"],
                    "count": g["count"],
                    "sample_resources": mres[:5],
                    "sample_detail": g["sampleDetail"][:200],
                    "recommendation": g["sampleRec"][:200],
                })
            shared_next: list[str] = []
            if idx + 1 < len(chain):
                nxt_dom = chain[idx + 1]
                shared_next = sorted(phase_res_sets.get(dom, set()) & phase_res_sets.get(nxt_dom, set()))[:5]
                total_score += len(shared_next) * 6

            steps.append({
                "step": idx + 1,
                "phase": dom,
                "mitre": MITRE.get(dom, ""),
                "domain_node_id": f"d:{dom}",
                "edge_to_next": ekinds[idx] if idx < len(ekinds) else None,
                "shared_resources_with_next": shared_next,
                "top_checks": top_checks,
            })

        built.append({
            "path_id": f"path-{len(built) + 1}",
            "title": " -> ".join(chain),
            "hop_count": len(chain),
            "mitre_tactics": [MITRE.get(d, "") for d in chain if d in MITRE],
            "worst_severity": SEV_ORDER[worst_idx],
            "risk_score": total_score,
            "steps": steps,
        })

    built.sort(key=lambda p: (-p["risk_score"], -p["hop_count"], p["title"]))
    lim = _clamp(max_paths, 8, 30)
    built = built[:lim]

    resource_pivots = _compute_pivots(
        db, min_phases=2, min_findings=2, severity=",".join(allowed_sevs), q=resource, limit=10
    )

    raw = db["raw"]
    return {
        "project_id": db.get("_project_id", ""),
        "profile": raw.get("profile") or "AWS Account",
        "regions": raw.get("regions") or raw.get("region") or "",
        "min_severity": min_sev,
        "total": len(built),
        "paths": built,
        "resource_pivots": resource_pivots,
    }


# ---------------------------------------------------------------------------
# AWS Account Scanner routes (audit/ integration, scoped per user)
# ---------------------------------------------------------------------------

class ScannerCredsTestBody(BaseModel):
    auth_mode: str = "profile"  # "profile" | "keys" | "default"
    profile: str = ""
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    aws_session_token: str = ""
    role_arn: str = ""
    external_id: str = ""
    region: str = "us-east-1"


class ScannerStartBody(ScannerCredsTestBody):
    project_name: str = ""
    regions: list[str] = Field(default_factory=list)
    lookback: int = 30
    org_accounts: list[str] = Field(default_factory=list)
    rules: list[str] = Field(default_factory=list)
    activate: bool = True


@app.get("/api/scanner/info")
async def api_scanner_info(_user_id=Depends(auth.get_current_user_id)):
    return {
        "rules": scanner.list_rule_descriptors(),
        "profiles": scanner.list_local_aws_profiles(),
        "common_regions": scanner.COMMON_AWS_REGIONS,
        "default_region": "us-east-1",
        "default_lookback": 30,
        "max_lookback": 90,
        "max_active_jobs": scanner.MAX_ACTIVE_JOBS_PER_USER,
    }


@app.post("/api/scanner/test-credentials")
async def api_scanner_test_credentials(
    body: ScannerCredsTestBody, _user_id=Depends(auth.get_current_user_id)
):
    try:
        regions = scanner.validate_regions(body.region or "us-east-1")
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))
    result = scanner.verify_credentials(
        auth_mode=body.auth_mode,
        profile=body.profile,
        aws_access_key_id=body.aws_access_key_id,
        aws_secret_access_key=body.aws_secret_access_key,
        aws_session_token=body.aws_session_token,
        role_arn=body.role_arn,
        external_id=body.external_id,
        region=regions[0],
    )
    return result


@app.get("/api/scanner/jobs")
async def api_scanner_list_jobs(user_id=Depends(auth.get_current_user_id)):
    return {"jobs": scanner.SCAN_MANAGER.list_jobs(user_id)}


@app.post("/api/scanner/jobs", status_code=status.HTTP_202_ACCEPTED)
async def api_scanner_start_job(
    body: ScannerStartBody, user_id=Depends(auth.get_current_user_id)
):
    def _save_scan(uid: str, payload: bytes, filename: str, pname: str, activate: bool):
        meta = storage.save_report(
            uid,
            payload,
            filename=filename,
            project_name=pname,
            activate=activate,
        )
        invalidate_db(uid, meta["id"])
        return meta

    try:
        job = scanner.SCAN_MANAGER.start_scan(
            user_id=user_id,
            project_name=body.project_name,
            auth_mode=body.auth_mode,
            profile=body.profile,
            aws_access_key_id=body.aws_access_key_id,
            aws_secret_access_key=body.aws_secret_access_key,
            aws_session_token=body.aws_session_token,
            role_arn=body.role_arn,
            external_id=body.external_id,
            region=body.region or "us-east-1",
            regions=body.regions,
            lookback=body.lookback,
            org_accounts=body.org_accounts,
            rule_names=body.rules,
            activate=body.activate,
            save_callback=_save_scan,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))
    return {"job": job}


@app.get("/api/scanner/jobs/{job_id}")
async def api_scanner_get_job(job_id: str, user_id=Depends(auth.get_current_user_id)):
    job = scanner.SCAN_MANAGER.get_job(user_id, job_id)
    if not job:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown scan job: {job_id}")
    return {"job": job}


@app.post("/api/scanner/jobs/{job_id}/cancel")
async def api_scanner_cancel_job(job_id: str, user_id=Depends(auth.get_current_user_id)):
    job = scanner.SCAN_MANAGER.cancel_job(user_id, job_id)
    if not job:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown scan job: {job_id}")
    return {"job": job}


@app.delete("/api/scanner/jobs/{job_id}")
async def api_scanner_delete_job(job_id: str, user_id=Depends(auth.get_current_user_id)):
    try:
        removed = scanner.SCAN_MANAGER.delete_job(user_id, job_id)
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc))
    if not removed:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"unknown scan job: {job_id}")
    return {"deleted": True, "id": job_id}


# ---------------------------------------------------------------------------
# Errors: keep the SPA's fetch-based clients from seeing HTML error pages
# ---------------------------------------------------------------------------

@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse(
            {"error": exc.detail}, status_code=exc.status_code, headers=exc.headers
        )
    return JSONResponse(
        {"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers
    )


# ---------------------------------------------------------------------------
# Static frontend — serve built React SPA (frontend/dist) with legacy fallback
# ---------------------------------------------------------------------------

FRONTEND_DIST = FRONTEND_DIR / "dist"
FRONTEND_ASSETS = FRONTEND_DIST / "assets"


@app.get("/")
async def index():
    dist_index = FRONTEND_DIST / "index.html"
    if dist_index.is_file():
        return FileResponse(
            dist_index,
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )
    return FileResponse(
        FRONTEND_DIR / "report_attack.html",
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )


if FRONTEND_ASSETS.is_dir():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_ASSETS)), name="spa-assets")

app.mount("/", StaticFiles(directory=str(FRONTEND_DIR)), name="static")
