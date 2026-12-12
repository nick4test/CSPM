#!/usr/bin/env python3
"""
AWS CDE Threat Hunting / PCI-DSS v4.0 Read-Only Audit Script (v6 - JSON output)
=================================================================================
Run from Kali against an assumed role with READ-ONLY access to:
S3, IAM, EC2, CloudTrail, KMS, Secrets Manager.

Audit rules live in the ``rules/`` package. Every module there that registers a
rule via the ``@rule`` decorator is auto-discovered and executed by this
entrypoint; add a new ``rules/*.py`` file to extend coverage.
"""

import argparse
import json

import boto3

from rules import load_rules
from rules.base import now_utc


def write_json(findings, scanned, gaps, output_path):
    report = {
        "generated_at": now_utc().isoformat(),
        "summary": {
            "total_findings": len(findings),
            "total_permission_gaps": len(gaps),
            "by_severity": {
                "CRITICAL": sum(1 for f in findings if f.severity == "CRITICAL"),
                "HIGH":     sum(1 for f in findings if f.severity == "HIGH"),
                "MEDIUM":   sum(1 for f in findings if f.severity == "MEDIUM"),
                "LOW":      sum(1 for f in findings if f.severity == "LOW"),
                "INFO":     sum(1 for f in findings if f.severity == "INFO"),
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
    with open(output_path, "w") as fh:
        json.dump(report, fh, indent=2, default=str)


# ---------------------------------------------------------------------------
# ENTRY POINT
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="AWS CDE PCI-DSS v4.0 Audit — JSON output")
    parser.add_argument("--profile",       default=None,            help="AWS CLI profile name")
    parser.add_argument("--region",        default="us-east-1",     help="Primary AWS region")
    parser.add_argument("--regions",       nargs="+", default=[],   help="Additional regions to scan")
    parser.add_argument("--output",        default="cde_report.json", help="Output JSON file path")
    parser.add_argument("--lookback",      type=int, default=30,    help="CloudTrail lookback days (max 90)")
    parser.add_argument("--org-accounts",  nargs="*", default=[],   help="Trusted org account IDs for cross-account checks")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile)
    all_regions = list({args.region} | set(args.regions))
    org_accounts = args.org_accounts

    rules = load_rules()
    global_rules = [r for r in rules if r.scope == "global"]
    region_rules = [r for r in rules if r.scope == "region"]

    all_findings, all_scanned, all_gaps = [], {}, []

    print(f"[*] Starting audit — region(s): {all_regions}")

    # --- Global / account-level ---
    for r in global_rules:
        if r.needs_lookback:
            print(f"[*] Auditing {r.label} (lookback={args.lookback}d)...")
        else:
            print(f"[*] Auditing {r.label}...")
        try:
            f, s, g = r.run(session, org_accounts, args.region, args.lookback)
            all_findings += f; all_scanned.update(s); all_gaps += g
        except Exception as e:
            print(f"  [!] {r.label} failed: {e}")

    # --- Per-region ---
    for r in all_regions:
        print(f"[*] Scanning region: {r}")
        for rule_obj in region_rules:
            try:
                f, s, g = rule_obj.run(session, org_accounts, r, args.lookback)
                all_findings += f; all_scanned.update(s); all_gaps += g
            except Exception as e:
                print(f"  [!] {rule_obj.func.__name__} in {r} failed: {e}")

    print(f"[+] {len(all_findings)} findings | {len(all_gaps)} permission gaps")
    write_json(all_findings, all_scanned, all_gaps, args.output)
    print(f"[+] Report saved: {args.output}")


if __name__ == "__main__":
    main()
