"""AWS audit scanner integration wrapping the ``audit/`` package.

Discovers local AWS CLI profiles (names/regions only, never secrets), validates
ephemeral or profile credentials via STS, executes selected ``@rule`` modules in
a background thread with progress + cooperative cancellation, and saves the
resulting CSPM JSON report directly into the user's multi-project store.
"""

from __future__ import annotations

import configparser
import datetime as dt
import json
import os
import re
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Optional

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

ROOT_DIR = Path(__file__).resolve().parent.parent
AUDIT_DIR = ROOT_DIR / "audit"

if str(AUDIT_DIR) not in sys.path:
    sys.path.insert(0, str(AUDIT_DIR))

from rules import load_rules  # noqa: E402
from rules.base import now_utc  # noqa: E402

_RULE_LOCK = threading.Lock()
_CACHED_RULES = None

REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
ACCOUNT_ID_RE = re.compile(r"^\d{12}$")

COMMON_AWS_REGIONS = [
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "ca-central-1",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-central-1",
    "eu-north-1",
    "ap-south-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-northeast-1",
    "ap-northeast-2",
    "sa-east-1",
    "me-south-1",
    "af-south-1",
]

MAX_LOG_LINES = 300
MAX_JOBS_PER_USER = 25
MAX_ACTIVE_JOBS_PER_USER = 2


def get_registered_rules():
    """Return the cached, deterministically ordered list of audit ``Rule`` objects."""
    global _CACHED_RULES
    with _RULE_LOCK:
        if _CACHED_RULES is None:
            _CACHED_RULES = load_rules()
        return list(_CACHED_RULES)


def list_rule_descriptors() -> list[dict[str, Any]]:
    """Return UI-friendly metadata for each available audit rule."""
    return [
        {
            "name": r.name,
            "label": r.label,
            "scope": r.scope,
            "order": r.order,
            "needs_org": bool(r.needs_org),
            "needs_lookback": bool(r.needs_lookback),
        }
        for r in get_registered_rules()
    ]


def list_local_aws_profiles() -> list[dict[str, str]]:
    """Return profile names and non-secret default regions from ``~/.aws``."""
    aws_dir = Path(os.environ.get("AWS_CONFIG_FILE", "")).parent if os.environ.get("AWS_CONFIG_FILE") else (Path.home() / ".aws")
    creds_path = Path(os.environ.get("AWS_SHARED_CREDENTIALS_FILE", "") or (aws_dir / "credentials"))
    conf_path = Path(os.environ.get("AWS_CONFIG_FILE", "") or (aws_dir / "config"))

    profiles: dict[str, dict[str, str]] = {}

    if conf_path.is_file():
        cp = configparser.RawConfigParser()
        try:
            cp.read(conf_path, encoding="utf-8")
            for sec in cp.sections():
                name = sec[8:].strip() if sec.startswith("profile ") else sec.strip()
                if not name:
                    continue
                entry = profiles.setdefault(name, {"name": name, "region": "", "source": "config"})
                if cp.has_option(sec, "region"):
                    entry["region"] = cp.get(sec, "region").strip()
        except Exception:
            pass

    if creds_path.is_file():
        cp = configparser.RawConfigParser()
        try:
            cp.read(creds_path, encoding="utf-8")
            for sec in cp.sections():
                name = sec.strip()
                if not name:
                    continue
                entry = profiles.setdefault(name, {"name": name, "region": "", "source": "credentials"})
                if entry["source"] == "config":
                    entry["source"] = "config+credentials"
        except Exception:
            pass

    return sorted(profiles.values(), key=lambda p: (0 if p["name"] == "default" else 1, p["name"]))


def validate_regions(primary: str, extra: list[str] | None = None) -> list[str]:
    """Validate and deduplicate AWS regions while preserving order."""
    raw = [primary.strip()] + [str(r).strip() for r in (extra or []) if str(r).strip()]
    ordered: list[str] = []
    seen: set[str] = set()
    for reg in raw:
        if not reg:
            continue
        if not REGION_RE.match(reg):
            raise ValueError(f"Invalid AWS region format: {reg!r}")
        if reg not in seen:
            seen.add(reg)
            ordered.append(reg)
    if not ordered:
        raise ValueError("At least one valid AWS region is required")
    return ordered


def validate_org_accounts(accounts: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for acct in accounts or []:
        s = str(acct).strip()
        if not s:
            continue
        if not ACCOUNT_ID_RE.match(s):
            raise ValueError(f"Invalid 12-digit AWS account ID: {s!r}")
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def build_aws_session(
    *,
    auth_mode: str = "profile",
    profile: str = "",
    aws_access_key_id: str = "",
    aws_secret_access_key: str = "",
    aws_session_token: str = "",
    role_arn: str = "",
    external_id: str = "",
    region: str = "us-east-1",
) -> boto3.Session:
    """Construct an isolated ``boto3.Session`` without writing secrets to disk."""
    mode = (auth_mode or "profile").strip().lower()
    if mode not in ("profile", "keys", "default"):
        raise ValueError(f"Unsupported auth_mode: {auth_mode!r}")

    if mode == "profile":
        prof = (profile or "").strip()
        if not prof:
            raise ValueError("AWS CLI profile name is required when auth_mode='profile'")
        base_session = boto3.Session(profile_name=prof, region_name=region)
    elif mode == "keys":
        ak = (aws_access_key_id or "").strip()
        sk = (aws_secret_access_key or "").strip()
        st = (aws_session_token or "").strip() or None
        if not ak or not sk:
            raise ValueError("aws_access_key_id and aws_secret_access_key are required when auth_mode='keys'")
        base_session = boto3.Session(
            aws_access_key_id=ak,
            aws_secret_access_key=sk,
            aws_session_token=st,
            region_name=region,
        )
    else:
        base_session = boto3.Session(region_name=region)

    target_role = (role_arn or "").strip()
    if not target_role:
        return base_session

    sts = base_session.client("sts", region_name=region, config=BotoConfig(connect_timeout=8, read_timeout=15))
    assume_kwargs: dict[str, Any] = {
        "RoleArn": target_role,
        "RoleSessionName": f"cspm-audit-{uuid.uuid4().hex[:8]}",
    }
    ext = (external_id or "").strip()
    if ext:
        assume_kwargs["ExternalId"] = ext
    resp = sts.assume_role(**assume_kwargs)
    creds = resp["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )


def verify_credentials(**kwargs) -> dict[str, Any]:
    """Validate credentials with ``sts:GetCallerIdentity`` without persisting anything."""
    region = (kwargs.get("region") or "us-east-1").strip()
    try:
        sess = build_aws_session(**kwargs)
        sts = sess.client("sts", region_name=region, config=BotoConfig(connect_timeout=6, read_timeout=10, retries={"max_attempts": 1}))
        ident = sts.get_caller_identity()
        return {
            "ok": True,
            "account_id": ident.get("Account", ""),
            "arn": ident.get("Arn", ""),
            "user_id": ident.get("UserId", ""),
            "region": region,
        }
    except (ClientError, BotoCoreError, NoCredentialsError, ProfileNotFound, ValueError) as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def build_report_dict(
    findings: list[Any],
    scanned: dict[str, Any],
    gaps: list[Any],
    *,
    profile_label: str = "",
    account_id: str = "",
    primary_region: str = "us-east-1",
    all_regions: list[str] | None = None,
    lookback: int = 30,
    rules_executed: list[str] | None = None,
) -> dict[str, Any]:
    """Build the CSPM audit JSON structure matching ``audit/auidnew.py``."""
    return {
        "generated_at": now_utc().isoformat(),
        "profile": profile_label or account_id or "aws-scan",
        "account_id": account_id,
        "region": primary_region,
        "regions": all_regions or [primary_region],
        "lookback_days": lookback,
        "rules_executed": rules_executed or [],
        "summary": {
            "total_findings": len(findings),
            "total_permission_gaps": len(gaps),
            "by_severity": {
                "CRITICAL": sum(1 for f in findings if f.severity == "CRITICAL"),
                "HIGH": sum(1 for f in findings if f.severity == "HIGH"),
                "MEDIUM": sum(1 for f in findings if f.severity == "MEDIUM"),
                "LOW": sum(1 for f in findings if f.severity == "LOW"),
                "INFO": sum(1 for f in findings if f.severity == "INFO"),
            },
        },
        "findings": [
            {
                "check": f.check,
                "resource": f.resource,
                "severity": f.severity,
                "detail": f.detail,
                "recommendation": f.ref,
            }
            for f in findings
        ],
        "permission_gaps": [
            {
                "check": g.check,
                "resource": g.resource,
                "severity": g.severity,
                "detail": g.detail,
                "recommendation": g.ref,
            }
            for g in gaps
        ],
        "scanned_resources": scanned,
    }


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class ScanManager:
    """In-memory background AWS scan orchestrator, strictly isolated per user_id."""

    def __init__(self, max_workers: int = 4):
        self._lock = threading.RLock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._user_order: dict[str, list[str]] = {}
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="aws-scan")

    def _public_job(self, job: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": job["id"],
            "status": job["status"],
            "project_name": job["project_name"],
            "auth_mode": job["auth_mode"],
            "profile": job["profile"],
            "account_id": job["account_id"],
            "region": job["region"],
            "regions": list(job["regions"]),
            "lookback": job["lookback"],
            "rules": list(job["rules"]),
            "activate": job["activate"],
            "created_at": job["created_at"],
            "started_at": job["started_at"],
            "finished_at": job["finished_at"],
            "total_steps": job["total_steps"],
            "completed_steps": job["completed_steps"],
            "progress": job["progress"],
            "current_rule": job["current_rule"],
            "current_region": job["current_region"],
            "findings_count": job["findings_count"],
            "permission_gaps_count": job["permission_gaps_count"],
            "scanned_categories": job["scanned_categories"],
            "logs": list(job["logs"]),
            "project": job["project"],
            "error": job["error"],
        }

    def _append_log(self, job_id: str, message: str, level: str = "info") -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            logs = job["logs"]
            logs.append({"ts": _now_iso(), "level": level, "message": message})
            if len(logs) > MAX_LOG_LINES:
                del logs[: len(logs) - MAX_LOG_LINES]

    def _update_job(self, job_id: str, **fields) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job:
                job.update(fields)

    def list_jobs(self, user_id: str) -> list[dict[str, Any]]:
        with self._lock:
            ids = list(self._user_order.get(user_id, []))
            out = []
            for jid in reversed(ids):
                job = self._jobs.get(jid)
                if job and job["user_id"] == user_id:
                    out.append(self._public_job(job))
            return out

    def get_job(self, user_id: str, job_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or job["user_id"] != user_id:
                return None
            return self._public_job(job)

    def cancel_job(self, user_id: str, job_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or job["user_id"] != user_id:
                return None
            ev = self._cancel_events.get(job_id)
            if ev and job["status"] in ("queued", "running"):
                ev.set()
                self._append_log(job_id, "Cancellation requested by user", "warn")
                if job["status"] == "queued":
                    job["status"] = "cancelled"
                    job["finished_at"] = _now_iso()
            return self._public_job(job)

    def delete_job(self, user_id: str, job_id: str) -> bool:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or job["user_id"] != user_id:
                return False
            if job["status"] in ("queued", "running"):
                raise ValueError("Cannot delete a scan job while it is active; cancel it first")
            self._jobs.pop(job_id, None)
            self._cancel_events.pop(job_id, None)
            order = self._user_order.get(user_id, [])
            if job_id in order:
                order.remove(job_id)
            return True

    def start_scan(
        self,
        *,
        user_id: str,
        project_name: str,
        auth_mode: str,
        profile: str,
        aws_access_key_id: str,
        aws_secret_access_key: str,
        aws_session_token: str,
        role_arn: str,
        external_id: str,
        region: str,
        regions: list[str],
        lookback: int,
        org_accounts: list[str],
        rule_names: list[str],
        activate: bool,
        save_callback: Callable[[str, bytes, str, str, bool], dict[str, Any]],
    ) -> dict[str, Any]:
        all_regions = validate_regions(region, regions)
        primary_region = all_regions[0]
        trusted_accounts = validate_org_accounts(org_accounts)
        lookback_days = max(1, min(90, int(lookback or 30)))

        registered = get_registered_rules()
        by_name = {r.name: r for r in registered}
        if rule_names:
            unknown = [name for name in rule_names if name not in by_name]
            if unknown:
                raise ValueError(f"Unknown audit rule(s): {', '.join(unknown)}")
            selected_set = set(rule_names)
            selected_rules = [r for r in registered if r.name in selected_set]
        else:
            selected_rules = registered

        if not selected_rules:
            raise ValueError("At least one audit rule must be selected")

        mode = (auth_mode or "profile").strip().lower()
        if mode == "profile" and not (profile or "").strip():
            raise ValueError("AWS profile name is required when auth_mode='profile'")
        if mode == "keys" and (not (aws_access_key_id or "").strip() or not (aws_secret_access_key or "").strip()):
            raise ValueError("Access Key ID and Secret Access Key are required when auth_mode='keys'")

        global_rules = [r for r in selected_rules if r.scope == "global"]
        region_rules = [r for r in selected_rules if r.scope == "region"]
        total_steps = len(global_rules) + len(region_rules) * len(all_regions)

        safe_label = (profile or "").strip() or ("role" if role_arn.strip() else mode)
        clean_proj_name = (project_name or "").strip() or f"aws-{safe_label}-{primary_region}"

        with self._lock:
            active_count = sum(
                1
                for jid in self._user_order.get(user_id, [])
                if self._jobs.get(jid, {}).get("status") in ("queued", "running")
            )
            if active_count >= MAX_ACTIVE_JOBS_PER_USER:
                raise ValueError(f"Maximum concurrent scans ({MAX_ACTIVE_JOBS_PER_USER}) already active")

            job_id = uuid.uuid4().hex[:12]
            cancel_ev = threading.Event()
            job = {
                "id": job_id,
                "user_id": user_id,
                "status": "queued",
                "project_name": clean_proj_name,
                "auth_mode": mode,
                "profile": (profile or "").strip(),
                "account_id": "",
                "region": primary_region,
                "regions": all_regions,
                "lookback": lookback_days,
                "rules": [r.name for r in selected_rules],
                "activate": bool(activate),
                "created_at": _now_iso(),
                "started_at": None,
                "finished_at": None,
                "total_steps": max(1, total_steps),
                "completed_steps": 0,
                "progress": 0,
                "current_rule": "",
                "current_region": "",
                "findings_count": 0,
                "permission_gaps_count": 0,
                "scanned_categories": 0,
                "logs": [{"ts": _now_iso(), "level": "info", "message": f"Queued scan across {', '.join(all_regions)} ({len(selected_rules)} rule modules)"}],
                "project": None,
                "error": "",
            }
            self._jobs[job_id] = job
            self._cancel_events[job_id] = cancel_ev
            order = self._user_order.setdefault(user_id, [])
            order.append(job_id)
            while len(order) > MAX_JOBS_PER_USER:
                old_id = order[0]
                if self._jobs.get(old_id, {}).get("status") in ("queued", "running"):
                    break
                order.pop(0)
                self._jobs.pop(old_id, None)
                self._cancel_events.pop(old_id, None)

        # Pass raw secrets only into this local worker closure; never persist them.
        creds_bundle = {
            "auth_mode": mode,
            "profile": (profile or "").strip(),
            "aws_access_key_id": aws_access_key_id,
            "aws_secret_access_key": aws_secret_access_key,
            "aws_session_token": aws_session_token,
            "role_arn": role_arn,
            "external_id": external_id,
            "region": primary_region,
        }

        def _worker():
            if cancel_ev.is_set():
                self._update_job(job_id, status="cancelled", finished_at=_now_iso())
                return

            self._update_job(job_id, status="running", started_at=_now_iso())
            account_id = ""
            try:
                self._append_log(job_id, f"Initializing AWS session ({mode})...")
                session = build_aws_session(**creds_bundle)
            except Exception as exc:
                msg = f"Failed to initialize AWS session: {exc}"
                self._append_log(job_id, msg, "error")
                self._update_job(job_id, status="failed", finished_at=_now_iso(), error=msg)
                return
            finally:
                creds_bundle.clear()

            try:
                sts = session.client(
                    "sts",
                    region_name=primary_region,
                    config=BotoConfig(connect_timeout=6, read_timeout=10, retries={"max_attempts": 1}),
                )
                ident = sts.get_caller_identity()
                account_id = ident.get("Account", "")
                self._update_job(job_id, account_id=account_id)
                self._append_log(job_id, f"Authenticated as {ident.get('Arn', account_id or 'AWS identity')} (Account {account_id})")
            except Exception as exc:
                msg = f"AWS credential verification failed (sts:GetCallerIdentity): {exc}"
                self._append_log(job_id, msg, "error")
                self._update_job(job_id, status="failed", finished_at=_now_iso(), error=msg)
                return

            all_findings: list[Any] = []
            all_scanned: dict[str, Any] = {}
            all_gaps: list[Any] = []
            completed = 0

            def _record_step(rule_obj, region_name: str):
                nonlocal completed
                completed += 1
                pct = min(99, int((completed / max(1, total_steps)) * 100))
                self._update_job(
                    job_id,
                    completed_steps=completed,
                    progress=pct,
                    findings_count=len(all_findings),
                    permission_gaps_count=len(all_gaps),
                    scanned_categories=len(all_scanned),
                )

            try:
                for rule_obj in global_rules:
                    if cancel_ev.is_set():
                        self._update_job(job_id, status="cancelled", finished_at=_now_iso(), current_rule="", current_region="")
                        return
                    self._update_job(job_id, current_rule=rule_obj.label or rule_obj.name, current_region="global")
                    self._append_log(job_id, f"Running global rule: {rule_obj.label or rule_obj.name}...")
                    try:
                        f, s, g = rule_obj.run(session, trusted_accounts, primary_region, lookback_days)
                        all_findings.extend(f)
                        all_scanned.update(s)
                        all_gaps.extend(g)
                        self._append_log(
                            job_id,
                            f"Completed {rule_obj.label or rule_obj.name}: +{len(f)} findings, +{len(g)} gaps",
                        )
                    except Exception as exc:
                        self._append_log(job_id, f"Rule {rule_obj.name} error: {exc}", "warn")
                    _record_step(rule_obj, "global")

                for reg in all_regions:
                    for rule_obj in region_rules:
                        if cancel_ev.is_set():
                            self._update_job(job_id, status="cancelled", finished_at=_now_iso(), current_rule="", current_region="")
                            return
                        self._update_job(job_id, current_rule=rule_obj.label or rule_obj.name, current_region=reg)
                        self._append_log(job_id, f"[{reg}] Running {rule_obj.label or rule_obj.name}...")
                        try:
                            f, s, g = rule_obj.run(session, trusted_accounts, reg, lookback_days)
                            all_findings.extend(f)
                            all_scanned.update(s)
                            all_gaps.extend(g)
                        except Exception as exc:
                            self._append_log(job_id, f"[{reg}] {rule_obj.name} error: {exc}", "warn")
                        _record_step(rule_obj, reg)

                profile_label = (job["profile"] or "").strip() or (f"account-{account_id}" if account_id else mode)
                report = build_report_dict(
                    all_findings,
                    all_scanned,
                    all_gaps,
                    profile_label=profile_label,
                    account_id=account_id,
                    primary_region=primary_region,
                    all_regions=all_regions,
                    lookback=lookback_days,
                    rules_executed=[r.name for r in selected_rules],
                )
                payload = json.dumps(report, indent=2, default=str).encode("utf-8")
                filename = f"aws_audit_{account_id or safe_label}_{primary_region}.json"
                meta = save_callback(user_id, payload, filename, clean_proj_name, bool(activate))
                self._append_log(
                    job_id,
                    f"Scan complete: {len(all_findings)} findings, {len(all_gaps)} gaps -> saved project '{meta.get('name', clean_proj_name)}'",
                    "success",
                )
                self._update_job(
                    job_id,
                    status="completed",
                    finished_at=_now_iso(),
                    progress=100,
                    current_rule="",
                    current_region="",
                    findings_count=len(all_findings),
                    permission_gaps_count=len(all_gaps),
                    scanned_categories=len(all_scanned),
                    project=meta,
                )
            except Exception as exc:
                msg = f"Unexpected scan failure: {exc}"
                self._append_log(job_id, msg, "error")
                self._update_job(job_id, status="failed", finished_at=_now_iso(), error=msg)

        self._pool.submit(_worker)
        return self.get_job(user_id, job_id)  # type: ignore[return-value]


SCAN_MANAGER = ScanManager()
