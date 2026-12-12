"""Example audit rule: flag S3 buckets missing a required tag.

HOW TO USE
----------
Copy this file into the ``rules/`` package and it is auto-discovered on the
next run -- no edits to ``auidnew.py`` are required::

    cp examples/example_rule.py rules/example_rule.py
    python3 auidnew.py --profile myprofile --output report.json

RULE CONTRACT
-------------
* Decorate the entry function with ``@rule(...)``.
* Signature by scope:
    - scope="region" -> (session, org_account_ids, region)
    - scope="global" -> (session, org_account_ids, region)
                        or (session, org_account_ids, lookback, region)
                        when ``needs_lookback=True``
* Return a 3-tuple ``(findings, scanned, gaps)``:
    - findings -> list[Finding] -> appended to report["findings"]
    - scanned  -> dict          -> merged into report["scanned_resources"]
    - gaps     -> list[Finding] -> appended to report["permission_gaps"]
* ``severity`` must be one of: CRITICAL, HIGH, MEDIUM, LOW, INFO.
* Never perform write/mutating AWS calls -- this is a read-only audit.

``order`` controls execution position (lower runs first). It only orders within
a section: all "global" rules run before all "region" rules.
"""

from rules.base import Finding, safe_call, err, is_denied, rule

REQUIRED_TAG = "DataClassification"


@rule("s3_required_tags", order=35, scope="global",
      label="S3 Required Tags", needs_org=True)
def audit_s3_required_tags(session, org_account_ids, region):
    s3 = session.client("s3", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    buckets_resp = safe_call(s3.list_buckets)
    if err(buckets_resp):
        (gaps if is_denied(buckets_resp) else findings).append(Finding(
            "List Buckets Failed", region, "INFO", buckets_resp["__error__"],
            "Grant s3:ListAllMyBuckets to run the required-tags rule"))
        return findings, scanned, gaps

    buckets = [b["Name"] for b in buckets_resp.get("Buckets", [])]
    scanned["S3 Buckets (Tag Audit)"] = buckets

    for bucket in buckets:
        tags_resp = safe_call(s3.get_bucket_tagging, Bucket=bucket)
        if err(tags_resp):
            code = tags_resp.get("__code__", "")
            if code in ("NoSuchTagSet", "NoSuchTagSetError"):
                findings.append(Finding(
                    "S3 Buckets Missing Required Tag", bucket, "MEDIUM",
                    f"No tags at all; required tag '{REQUIRED_TAG}' is missing",
                    f"Tag the bucket with {REQUIRED_TAG} to support data classification"))
            elif is_denied(tags_resp):
                gaps.append(Finding(
                    "Bucket Tag Check Denied", bucket, "INFO", tags_resp["__error__"],
                    "Grant s3:GetBucketTagging to run the required-tags rule"))
            continue

        keys = {t.get("Key") for t in tags_resp.get("TagSet", [])}
        if REQUIRED_TAG not in keys:
            present = sorted(k for k in keys if k)
            findings.append(Finding(
                "S3 Buckets Missing Required Tag", bucket, "MEDIUM",
                f"Required tag '{REQUIRED_TAG}' is not present (found: {present})",
                f"Tag the bucket with {REQUIRED_TAG} to support data classification"))

    return findings, scanned, gaps
