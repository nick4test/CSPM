import json
from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found,
    _statements, rule,
)


# ---------------------------------------------------------------------------
# S3 DOMAIN (restored read-only checks matching base.py NOT_FOUND_CODES)
# ---------------------------------------------------------------------------

ALL_USERS_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


@rule("s3", order=30, scope="global", label="S3", needs_org=True)
def audit_s3(session, org_account_ids, region):
    s3 = session.client("s3", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    buckets_resp = safe_call(s3.list_buckets)
    if err(buckets_resp):
        (gaps if is_denied(buckets_resp) else findings).append(Finding(
            "List Buckets Failed", "account", "INFO", buckets_resp["__error__"],
            "Grant s3:ListAllMyBuckets to audit S3 security posture"))
        return findings, scanned, gaps

    buckets = [b["Name"] for b in buckets_resp.get("Buckets", []) if b.get("Name")]
    scanned["S3 Buckets"] = buckets

    trusted = set(str(a) for a in (org_account_ids or []) if a)

    for bucket in buckets:
        # 1. Public Access Block
        pab = safe_call(s3.get_public_access_block, Bucket=bucket)
        if err(pab):
            if is_true_not_found(pab, "get_public_access_block"):
                findings.append(Finding(
                    "Buckets With Incomplete Public Access Block", bucket, "HIGH",
                    "No PublicAccessBlock configuration found on bucket",
                    "Enable all four S3 Block Public Access flags unless public hosting is intentional"))
            elif is_denied(pab):
                gaps.append(Finding(
                    "Bucket Public Access Block Check Denied", bucket, "INFO", pab["__error__"],
                    "Grant s3:GetBucketPublicAccessBlock to verify public access protections"))
        else:
            cfg = pab.get("PublicAccessBlockConfiguration", {})
            missing = [k for k in (
                "BlockPublicAcls", "IgnorePublicAcls",
                "BlockPublicPolicy", "RestrictPublicBuckets",
            ) if not cfg.get(k, False)]
            if missing:
                findings.append(Finding(
                    "Buckets With Incomplete Public Access Block", bucket, "HIGH",
                    f"PublicAccessBlock flags disabled: {', '.join(missing)}",
                    "Enable all four S3 Block Public Access settings on the bucket"))

        # 2. ACL public exposure
        acl = safe_call(s3.get_bucket_acl, Bucket=bucket)
        if not err(acl):
            for grant in acl.get("Grants", []):
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                perm = grant.get("Permission", "")
                if uri in ALL_USERS_URIS:
                    sev = "CRITICAL" if perm in ("FULL_CONTROL", "WRITE", "WRITE_ACP") else "HIGH"
                    findings.append(Finding(
                        "Buckets With Public s3:ListBucket" if perm == "READ" else "Buckets With Public ACL",
                        bucket, sev,
                        f"ACL grants {perm} to {uri.rsplit('/', 1)[-1]}",
                        "Remove public group grants from bucket ACL and enforce BucketOwnerEnforced"))
        elif is_denied(acl):
            gaps.append(Finding(
                "Bucket ACL Check Denied", bucket, "INFO", acl["__error__"],
                "Grant s3:GetBucketAcl to inspect bucket ACL grants"))

        # 3. Bucket policy wildcard / cross-account / TLS / VPC restriction
        pol = safe_call(s3.get_bucket_policy, Bucket=bucket)
        has_vpc_restrict = False
        if not err(pol) and pol.get("Policy"):
            try:
                doc = json.loads(pol["Policy"])
                for stmt in _statements(doc):
                    eff = stmt.get("Effect", "")
                    cond = stmt.get("Condition", {})
                    cond_str = json.dumps(cond)
                    if "aws:SourceVpce" in cond_str or "aws:SourceVpc" in cond_str:
                        has_vpc_restrict = True
                    if eff != "Allow":
                        continue
                    principal = stmt.get("Principal")
                    actions = stmt.get("Action", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    p_aws = principal.get("AWS") if isinstance(principal, dict) else principal
                    if p_aws == "*" or (isinstance(p_aws, list) and "*" in p_aws):
                        if not cond:
                            findings.append(Finding(
                                "Buckets With Wildcard Principal in Policy", bucket, "CRITICAL",
                                f"Unconditional Allow Principal='*' for actions={actions}",
                                "Restrict Principal to specific IAM roles/accounts or require explicit Condition"))
                        if any(a.lower() in ("s3:listbucket", "s3:*", "*") for a in actions):
                            findings.append(Finding(
                                "Buckets With Public s3:ListBucket", bucket, "HIGH",
                                f"Bucket policy grants {actions} to Principal='*'",
                                "Restrict s3:ListBucket to authorized principals"))
                    elif trusted and p_aws:
                        plist = p_aws if isinstance(p_aws, list) else [p_aws]
                        ext = [p for p in plist if not any(acct in str(p) for acct in trusted) and "*" not in str(p)]
                        if ext:
                            findings.append(Finding(
                                "Buckets With External Account Access", bucket, "MEDIUM",
                                f"Policy allows principals outside org accounts: {ext[:3]}",
                                "Verify cross-account S3 bucket access is authorized"))
            except Exception:
                pass
        elif err(pol) and not is_true_not_found(pol, "get_bucket_policy") and is_denied(pol):
            gaps.append(Finding(
                "Bucket Policy Check Denied", bucket, "INFO", pol["__error__"],
                "Grant s3:GetBucketPolicy to inspect bucket policies"))

        if not has_vpc_restrict:
            findings.append(Finding(
                "Buckets Without VPC Endpoint Restriction", bucket, "LOW",
                "No aws:SourceVpce or aws:SourceVpc condition detected in bucket policy",
                "Consider restricting sensitive CDE bucket policies to approved VPC endpoints"))

        # 4. Encryption at rest
        enc = safe_call(s3.get_bucket_encryption, Bucket=bucket)
        if err(enc):
            if is_true_not_found(enc, "get_bucket_encryption"):
                findings.append(Finding(
                    "Buckets Without Default Encryption", bucket, "HIGH",
                    "ServerSideEncryptionConfigurationNotFoundError",
                    "Enable default SSE-S3 or SSE-KMS encryption on the S3 bucket"))
            elif is_denied(enc):
                gaps.append(Finding(
                    "Bucket Encryption Check Denied", bucket, "INFO", enc["__error__"],
                    "Grant s3:GetEncryptionConfiguration to inspect bucket encryption"))

        # 5. Versioning & MFA Delete
        ver = safe_call(s3.get_bucket_versioning, Bucket=bucket)
        if not err(ver):
            if ver.get("Status") != "Enabled":
                findings.append(Finding(
                    "Buckets Without Versioning Enabled", bucket, "MEDIUM",
                    f"Versioning Status={ver.get('Status', 'Disabled')}",
                    "Enable S3 bucket versioning to protect against accidental deletion or ransomware"))
            if ver.get("MFADelete") != "Enabled":
                findings.append(Finding(
                    "S3 Bucket MFA Delete Enabled", bucket, "LOW",
                    f"MFADelete={ver.get('MFADelete', 'Disabled')}",
                    "Consider enabling MFA Delete on critical archive/audit buckets"))
        elif is_denied(ver):
            gaps.append(Finding(
                "Bucket Versioning Check Denied", bucket, "INFO", ver["__error__"],
                "Grant s3:GetBucketVersioning to verify bucket versioning"))

        # 6. Access Logging
        log = safe_call(s3.get_bucket_logging, Bucket=bucket)
        if not err(log):
            if not log.get("LoggingEnabled"):
                findings.append(Finding(
                    "Buckets Without Access Logging", bucket, "MEDIUM",
                    "Server access logging is not configured",
                    "Enable S3 server access logging or CloudTrail S3 data events"))
        elif is_denied(log):
            gaps.append(Finding(
                "Bucket Logging Check Denied", bucket, "INFO", log["__error__"],
                "Grant s3:GetBucketLogging to verify bucket logging"))

        # 7. Object Lock & Replication (informational/compliance posture)
        lock = safe_call(s3.get_object_lock_configuration, Bucket=bucket)
        if err(lock) and lock.get("__code__") == "ObjectLockConfigurationNotFoundError":
            findings.append(Finding(
                "S3 Object Lock", bucket, "INFO",
                "Object Lock not enabled on bucket",
                "Enable Object Lock on WORM/immutable audit log buckets if required"))

        rep = safe_call(s3.get_bucket_replication, Bucket=bucket)
        if err(rep) and is_true_not_found(rep, "get_bucket_replication"):
            findings.append(Finding(
                "Buckets With Replication Configured", bucket, "INFO",
                "No cross-region/same-region replication rule configured",
                "Configure S3 replication for critical disaster-recovery buckets if needed"))

    if not buckets and not gaps:
        findings.append(Finding("No S3 Buckets Found", "account", "INFO",
                                "No S3 buckets present in account", "No action required"))

    return findings, scanned, gaps
