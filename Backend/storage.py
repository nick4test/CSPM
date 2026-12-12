"""Per-user multi-project storage for AWS security audit JSON reports.

Layout::

    Backend/data/
      cspm.db                                   users / refresh tokens / API keys (db.py)
      .jwt_secret                               signing secret, 0600
      uploads/<user_id>/
        active.json                             {"project_id": "<id>"}
        projects/<project_id>/report.json       normalized report JSON
        projects/<project_id>/meta.json         project & upload metadata

Legacy single-report uploads (``uploads/<user_id>/report.json``) are
automatically migrated into ``projects/<slug>/`` on first access.
"""

import hashlib
import json
import os
import re
import shutil
import time
from pathlib import Path

DATA_DIR = Path(os.getenv("CSPM_DATA_DIR") or (Path(__file__).parent / "data"))
UPLOADS_DIR = DATA_DIR / "uploads"

REPORT_NAME = "report.json"
META_NAME = "meta.json"
ACTIVE_NAME = "active.json"
PROJECTS_DIR = "projects"

USER_ID_RE = re.compile(r"^[0-9a-f]{32}$")
PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MAX_UPLOAD_BYTES = 64 * 1024 * 1024
MAX_FINDINGS = 500_000

SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
SEVERITY_ALIASES = {
    "CRIT": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "ERROR": "HIGH",
    "ERR": "HIGH",
    "MED": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "WARN": "MEDIUM",
    "WARNING": "MEDIUM",
    "MODERATE": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
    "INFORMATIONAL": "INFO",
    "NONE": "INFO",
}

_CORE_FINDING_KEYS = {
    "check", "check_name", "title", "rule",
    "resource", "resource_id", "arn", "target",
    "severity", "sev", "level",
    "detail", "description", "message", "reason",
    "recommendation", "ref", "remediation", "fix",
}


class StorageError(Exception):
    """Raised for a rejected upload or invalid project reference."""


def _iso_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _check_user_id(user_id):
    """User ids are server-generated, but never trust a path component."""
    if not isinstance(user_id, str) or not USER_ID_RE.match(user_id):
        raise StorageError("invalid user id")
    return user_id


def _check_project_id(project_id):
    """Validate a project id is a safe single path segment."""
    if (
        not isinstance(project_id, str)
        or project_id in (".", "..")
        or not PROJECT_ID_RE.match(project_id)
    ):
        raise StorageError("invalid project id")
    return project_id


def slugify_project_id(raw_name):
    """Turn a filename or project name into a safe URL/path-friendly id."""
    text = str(raw_name or "").strip()
    if text.lower().endswith(".json"):
        text = text[:-5]
    text = re.sub(r"[^A-Za-z0-9._-]+", "-", text)
    text = text.strip(".-_")[:48]
    return text or "project"


def user_dir(user_id):
    path = UPLOADS_DIR / _check_user_id(user_id)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def projects_dir(user_id):
    path = user_dir(user_id) / PROJECTS_DIR
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def active_file(user_id):
    return user_dir(user_id) / ACTIVE_NAME


def project_dir(user_id, project_id):
    return projects_dir(user_id) / _check_project_id(project_id)


def _atomic_write_bytes(target: Path, data: bytes):
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = target.with_suffix(target.suffix + ".tmp")
    with tmp.open("wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, target)


def _atomic_write_json(target: Path, obj, indent=2):
    text = json.dumps(obj, indent=indent) if indent else json.dumps(obj, separators=(",", ":"))
    _atomic_write_bytes(target, text.encode("utf-8"))


def _read_json_safe(path: Path, default=None):
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _migrate_legacy(user_id):
    """Migrate legacy single-file uploads/<user_id>/report.json into projects/."""
    udir = user_dir(user_id)
    legacy_report = udir / REPORT_NAME
    if not legacy_report.is_file():
        return

    legacy_meta_path = udir / META_NAME
    legacy_meta = _read_json_safe(legacy_meta_path, {}) or {}
    raw_report = _read_json_safe(legacy_report, {}) or {}

    display_name = (
        legacy_meta.get("project")
        or legacy_meta.get("name")
        or raw_report.get("profile")
        or Path(legacy_meta.get("filename") or "default").stem
        or "default"
    )
    pid = _unique_project_id(user_id, slugify_project_id(display_name))
    pdir = project_dir(user_id, pid)
    pdir.mkdir(parents=True, exist_ok=True, mode=0o700)

    os.replace(legacy_report, pdir / REPORT_NAME)
    if legacy_meta_path.is_file():
        os.replace(legacy_meta_path, pdir / META_NAME)

    meta = _read_json_safe(pdir / META_NAME, {}) or {}
    stat = (pdir / REPORT_NAME).stat()
    meta.setdefault("id", pid)
    meta.setdefault("name", str(display_name)[:120])
    meta.setdefault("filename", legacy_meta.get("filename", "report.json"))
    meta.setdefault("uploaded_at", legacy_meta.get("uploaded_at", _iso_now()))
    meta.setdefault("bytes", stat.st_size)
    meta.setdefault("profile", _as_text(raw_report.get("profile")))
    meta.setdefault("regions", _regions_text(raw_report))
    meta.setdefault("generated_at", _as_text(raw_report.get("generated_at")))
    meta.setdefault("findings", len(raw_report.get("findings", [])) if isinstance(raw_report, dict) else 0)
    meta.setdefault("permission_gaps", len(raw_report.get("permission_gaps", [])) if isinstance(raw_report, dict) else 0)
    _atomic_write_json(pdir / META_NAME, meta)

    if not active_file(user_id).is_file():
        _atomic_write_json(active_file(user_id), {"project_id": pid})


def _unique_project_id(user_id, base_slug):
    pdir = projects_dir(user_id)
    if not (pdir / base_slug).exists():
        return base_slug
    idx = 2
    while True:
        cand = f"{base_slug[:42]}-{idx}"
        if not (pdir / cand).exists():
            return cand
        idx += 1


def _project_ids(user_id):
    _migrate_legacy(user_id)
    pdir = projects_dir(user_id)
    out = []
    for entry in pdir.iterdir():
        if entry.is_dir() and (entry / REPORT_NAME).is_file() and PROJECT_ID_RE.match(entry.name):
            out.append(entry.name)
    return out


def get_active_project_id(user_id):
    """Return the user's active project id, or the first available one, or None."""
    ids = _project_ids(user_id)
    if not ids:
        return None
    state = _read_json_safe(active_file(user_id), {}) or {}
    pid = state.get("project_id")
    if pid in ids:
        return pid
    # Fallback to most recently uploaded project
    projects = list_projects(user_id)
    if projects:
        chosen = projects[0]["id"]
        _atomic_write_json(active_file(user_id), {"project_id": chosen})
        return chosen
    return None


def set_active_project(user_id, project_id):
    """Select an existing project as active for the user."""
    _migrate_legacy(user_id)
    pid = _check_project_id(project_id)
    if not (project_dir(user_id, pid) / REPORT_NAME).is_file():
        raise StorageError(f"unknown project: {pid}")
    _atomic_write_json(active_file(user_id), {"project_id": pid})
    return describe(user_id, pid)


def _effective_project_id(user_id, project_id=None):
    _migrate_legacy(user_id)
    if project_id:
        return _check_project_id(project_id)
    return get_active_project_id(user_id)


def report_path(user_id, project_id=None):
    pid = _effective_project_id(user_id, project_id)
    if not pid:
        return None
    return project_dir(user_id, pid) / REPORT_NAME


def meta_path(user_id, project_id=None):
    pid = _effective_project_id(user_id, project_id)
    if not pid:
        return None
    return project_dir(user_id, pid) / META_NAME


def has_report(user_id, project_id=None):
    path = report_path(user_id, project_id)
    return path is not None and path.is_file()


def resolve_report(user_id, project_id=None):
    """Path to the requested (or active) project's report, or None."""
    path = report_path(user_id, project_id)
    return path if path is not None and path.is_file() else None


def _describe_one(user_id, pid, active_pid):
    rpath = project_dir(user_id, pid) / REPORT_NAME
    if not rpath.is_file():
        return None
    mpath = project_dir(user_id, pid) / META_NAME
    meta = _read_json_safe(mpath, {}) or {}
    stat = rpath.stat()
    return {
        "available": True,
        "source": "upload",
        "project_id": pid,
        "id": pid,
        "name": meta.get("name") or meta.get("profile") or pid,
        "active": pid == active_pid,
        "path": str(rpath),
        "bytes": stat.st_size,
        "sha256": meta.get("sha256", ""),
        "filename": meta.get("filename", ""),
        "profile": meta.get("profile", ""),
        "regions": meta.get("regions", ""),
        "generated_at": meta.get("generated_at", ""),
        "uploaded_at": meta.get("uploaded_at", ""),
        "findings": meta.get("findings", 0),
        "permission_gaps": meta.get("permission_gaps", 0),
        "severity_counts": meta.get("severity_counts", {}),
    }


def list_projects(user_id):
    """Return all uploaded projects for the user, newest first."""
    _migrate_legacy(user_id)
    ids = _project_ids(user_id)
    if not ids:
        return []
    state = _read_json_safe(active_file(user_id), {}) or {}
    active_pid = state.get("project_id")
    if active_pid not in ids:
        active_pid = None
    items = []
    for pid in ids:
        info = _describe_one(user_id, pid, active_pid)
        if info:
            items.append(info)
    items.sort(key=lambda x: (x.get("uploaded_at") or "", x["id"]), reverse=True)
    if items and not any(x["active"] for x in items):
        items[0]["active"] = True
    return items


def describe(user_id, project_id=None):
    """Describe the active (or specified) report for /api/dataset and /api/meta."""
    _migrate_legacy(user_id)
    if project_id:
        pid = _check_project_id(project_id)
        active_pid = get_active_project_id(user_id)
        info = _describe_one(user_id, pid, active_pid)
        if info is None:
            raise StorageError(f"unknown project: {pid}")
        return info

    pid = get_active_project_id(user_id)
    if pid is None:
        return {
            "available": False,
            "source": "none",
            "project_id": "",
            "id": "",
            "name": "",
            "active": False,
            "path": "",
            "bytes": 0,
            "sha256": "",
            "filename": "",
            "profile": "",
            "regions": "",
            "generated_at": "",
            "uploaded_at": "",
            "findings": 0,
            "permission_gaps": 0,
            "severity_counts": {},
        }
    return _describe_one(user_id, pid, pid)


def rename_project(user_id, project_id, new_name):
    """Update the display name of an existing project."""
    _migrate_legacy(user_id)
    pid = _check_project_id(project_id)
    pdir = project_dir(user_id, pid)
    if not (pdir / REPORT_NAME).is_file():
        raise StorageError(f"unknown project: {pid}")
    clean = str(new_name or "").strip()[:120]
    if not clean:
        raise StorageError("project name cannot be empty")
    mpath = pdir / META_NAME
    meta = _read_json_safe(mpath, {}) or {}
    meta["id"] = pid
    meta["name"] = clean
    _atomic_write_json(mpath, meta)
    return describe(user_id, pid)


def delete_report(user_id, project_id=None):
    """Delete one project (or the active project when project_id is None)."""
    _migrate_legacy(user_id)
    pid = _check_project_id(project_id) if project_id else get_active_project_id(user_id)
    if not pid:
        return False
    pdir = project_dir(user_id, pid)
    if not pdir.is_dir():
        return False
    shutil.rmtree(pdir)
    # Re-point active.json if we deleted the active project
    remaining = list_projects(user_id)
    if remaining:
        _atomic_write_json(active_file(user_id), {"project_id": remaining[0]["id"]})
    else:
        active_file(user_id).unlink(missing_ok=True)
    return True


# ---------------------------------------------------------------------------
# Upload & normalization
# ---------------------------------------------------------------------------

def _as_text(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, list):
        return ", ".join(_as_text(v) for v in value if v is not None)
    if isinstance(value, dict):
        for k in ("id", "name", "arn", "resource", "title"):
            if k in value and value[k] is not None:
                return _as_text(value[k])
        return json.dumps(value, separators=(",", ":"))
    return str(value)


def _regions_text(raw):
    if not isinstance(raw, dict):
        return ""
    val = raw.get("regions")
    if val is None or val == "":
        val = raw.get("region")
    return _as_text(val)


def _normalize_item(item, kind):
    """Validate one finding/gap record and normalize common schema variations."""
    if not isinstance(item, dict):
        raise StorageError(f"{kind} entries must be objects")

    check = (
        _as_text(item.get("check"))
        or _as_text(item.get("check_name"))
        or _as_text(item.get("title"))
        or _as_text(item.get("rule"))
    ).strip()
    if not check:
        raise StorageError(f"every {kind} needs a non-empty 'check'")

    raw_sev = _as_text(
        item.get("severity") if item.get("severity") is not None
        else (item.get("sev") if item.get("sev") is not None else item.get("level"))
    ).strip().upper()
    if not raw_sev:
        severity = "INFO" if kind == "permission gap" else "INFO"
    elif raw_sev in SEVERITY_ALIASES:
        severity = SEVERITY_ALIASES[raw_sev]
    elif raw_sev in SEVERITIES:
        severity = raw_sev
    else:
        raise StorageError(
            f"{kind} '{check}' has severity '{item.get('severity')}'; "
            f"expected one of {sorted(SEVERITIES)}"
        )

    resource = (
        _as_text(item.get("resource"))
        or _as_text(item.get("resource_id"))
        or _as_text(item.get("arn"))
        or _as_text(item.get("target"))
    )
    detail = (
        _as_text(item.get("detail"))
        or _as_text(item.get("description"))
        or _as_text(item.get("message"))
        or _as_text(item.get("reason"))
    )
    ref = (
        _as_text(item.get("recommendation"))
        or _as_text(item.get("ref"))
        or _as_text(item.get("remediation"))
        or _as_text(item.get("fix"))
    )

    out = {
        "check": check,
        "resource": resource,
        "severity": severity,
        "detail": detail,
        "recommendation": ref,
    }
    # Preserve extra fields (e.g. poc, steps, impact, service, region, mitre)
    for k, v in item.items():
        if k not in _CORE_FINDING_KEYS and v is not None and v != "":
            out[k] = v
    return out


def _normalize_scanned(scanned):
    """Normalize scanned_resources into {category: [str, ...] | int}."""
    if not isinstance(scanned, dict):
        raise StorageError("'scanned_resources' must be an object")
    clean = {}
    for cat, value in scanned.items():
        if isinstance(value, bool):
            raise StorageError("'scanned_resources' values must be arrays or counts")
        if isinstance(value, int):
            clean[str(cat)] = value
        elif isinstance(value, list):
            clean[str(cat)] = [_as_text(v) for v in value if v is not None]
        elif isinstance(value, dict):
            if "items" in value and isinstance(value["items"], list):
                clean[str(cat)] = [_as_text(v) for v in value["items"] if v is not None]
            elif "count" in value and isinstance(value["count"], int) and not isinstance(value["count"], bool):
                clean[str(cat)] = value["count"]
            else:
                clean[str(cat)] = [str(k) for k in value.keys()]
        else:
            raise StorageError("'scanned_resources' values must be arrays or counts")
    return clean


def _unwrap_raw_report(raw):
    """Accept standard report dicts, wrapped dicts ({report: ...}), or bare arrays."""
    if isinstance(raw, list):
        return {"findings": raw}
    if not isinstance(raw, dict):
        raise StorageError("the report must be a JSON object")
    if "findings" not in raw and "permission_gaps" not in raw:
        for wrapper in ("report", "data", "result"):
            inner = raw.get(wrapper)
            if isinstance(inner, dict) and ("findings" in inner or "permission_gaps" in inner):
                return inner
    return raw


def validate_report(raw):
    """Structural validation of an uploaded report. Returns a cleaned copy."""
    raw = _unwrap_raw_report(raw)

    findings = raw.get("findings")
    if findings is None:
        findings = []
    gaps = raw.get("permission_gaps")
    if gaps is None:
        gaps = []
    scanned = raw.get("scanned_resources")
    if scanned is None:
        scanned = {}

    if not isinstance(findings, list):
        raise StorageError("'findings' must be an array")
    if not isinstance(gaps, list):
        raise StorageError("'permission_gaps' must be an array")
    if len(findings) + len(gaps) > MAX_FINDINGS:
        raise StorageError(f"report exceeds {MAX_FINDINGS} findings")

    norm_findings = [_normalize_item(i, "finding") for i in findings]
    norm_gaps = [_normalize_item(i, "permission gap") for i in gaps]
    norm_scanned = _normalize_scanned(scanned)

    profile = (
        _as_text(raw.get("profile"))
        or _as_text(raw.get("account_id"))
        or _as_text(raw.get("account"))
        or _as_text(raw.get("project"))
    )

    return {
        "generated_at": _as_text(raw.get("generated_at")) or _iso_now(),
        "profile": profile,
        "regions": _regions_text(raw),
        "summary": raw["summary"] if isinstance(raw.get("summary"), dict) else {},
        "findings": norm_findings,
        "permission_gaps": norm_gaps,
        "scanned_resources": norm_scanned,
    }


def save_report(
    user_id,
    payload,
    filename="",
    project_name="",
    project_id="",
    activate=True,
    overwrite=False,
):
    """Validate and atomically persist an uploaded report into a user project."""
    _migrate_legacy(user_id)

    if not isinstance(payload, (bytes, bytearray)):
        raise StorageError("expected the raw JSON body")
    if not payload:
        raise StorageError("empty upload")
    if len(payload) > MAX_UPLOAD_BYTES:
        raise StorageError(
            f"file is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB"
        )

    try:
        text = bytes(payload).decode("utf-8-sig")
        raw = json.loads(text)
    except UnicodeDecodeError:
        raise StorageError("file is not valid UTF-8 JSON (looks like a binary or Excel file)")
    except ValueError as e:
        raise StorageError(f"invalid JSON: {e}")

    report = validate_report(raw)

    body = json.dumps(report, separators=(",", ":")).encode("utf-8")
    if len(body) > MAX_UPLOAD_BYTES:
        raise StorageError("file is larger than the upload limit")

    clean_filename = os.path.basename(filename or "")[:200]
    display_name = (
        str(project_name or "").strip()
        or report.get("profile")
        or (Path(clean_filename).stem if clean_filename else "")
        or "project"
    )[:120]

    if project_id:
        pid = _check_project_id(project_id)
    else:
        base_slug = slugify_project_id(project_name or Path(clean_filename).stem or report.get("profile") or "project")
        if overwrite and (project_dir(user_id, base_slug) / REPORT_NAME).is_file():
            pid = base_slug
        else:
            pid = _unique_project_id(user_id, base_slug)

    pdir = project_dir(user_id, pid)
    pdir.mkdir(parents=True, exist_ok=True, mode=0o700)

    _atomic_write_bytes(pdir / REPORT_NAME, body)

    sev_counts = {s: 0 for s in SEVERITIES}
    for f in report["findings"]:
        sev = f["severity"]
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    meta = {
        "id": pid,
        "name": display_name,
        "filename": clean_filename,
        "profile": report.get("profile", ""),
        "regions": report.get("regions", ""),
        "generated_at": report.get("generated_at", ""),
        "uploaded_at": _iso_now(),
        "sha256": hashlib.sha256(body).hexdigest(),
        "bytes": len(body),
        "findings": len(report["findings"]),
        "permission_gaps": len(report["permission_gaps"]),
        "severity_counts": sev_counts,
    }
    _atomic_write_json(pdir / META_NAME, meta)

    if activate or get_active_project_id(user_id) is None:
        _atomic_write_json(active_file(user_id), {"project_id": pid})

    return meta


def read_report(user_id, project_id=None):
    """The user's uploaded report as parsed JSON, or None when there is none."""
    path = resolve_report(user_id, project_id)
    if path is None:
        return None
    with path.open(encoding="utf-8") as f:
        return json.load(f)
