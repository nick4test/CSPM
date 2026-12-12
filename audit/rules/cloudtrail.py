import datetime
import json
from botocore.exceptions import ClientError
from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found, now_utc,
    _paginate_all, _statements, _has_wildcard_action, _collect_actions,
    ACCESS_DENIED_CODES, NOT_FOUND_CODES, ADMIN_POLICY_NAMES, rule,
)


# ---------------------------------------------------------------------------
# CLOUDTRAIL DOMAIN
# ---------------------------------------------------------------------------

@rule("cloudtrail", order=40, scope="global", label="CloudTrail", needs_org=True, needs_lookback=True)
def audit_cloudtrail(session, org_account_ids, lookback_days, region):
    ct = session.client("cloudtrail", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    trails_resp = safe_call(ct.describe_trails, includeShadowTrails=True)
    trails = []
    if err(trails_resp):
        if is_denied(trails_resp):
            gaps.append(Finding("Describe Trails Denied", region, "INFO", trails_resp["__error__"],
                                 "Grant cloudtrail:DescribeTrails to verify trail configuration"))
    else:
        trails = trails_resp.get("trailList", [])

    scanned["CloudTrail Trails"] = [t.get("Name") for t in trails]

    if not trails:
        findings.append(Finding(
            "No CloudTrail Trails Configured", "account", "CRITICAL",
            "describe_trails returned zero trails",
            "Create at least one multi-region trail with log file validation (PCI-DSS Req 10.2)"))
    else:
        any_multiregion_logging = False
        for t in trails:
            tname = t.get("Name")
            arn = t.get("TrailARN")

            if not t.get("IsMultiRegionTrail"):
                findings.append(Finding(
                    "Trails Not Configured as Multi-Region", tname, "HIGH",
                    "IsMultiRegionTrail=False - events in other regions won't be captured",
                    "Recreate/update as a multi-region trail"))

            if not t.get("LogFileValidationEnabled"):
                findings.append(Finding(
                    "Trails Without Log File Validation", tname, "HIGH",
                    "LogFileValidationEnabled=False - log tampering would go undetected",
                    "Enable log file validation (PCI-DSS Req 10.5.2)"))

            if not t.get("KmsKeyId"):
                findings.append(Finding(
                    "Trails Without SSE-KMS Encryption", tname, "MEDIUM",
                    "No KmsKeyId set on trail - logs stored with default S3 encryption only",
                    "Encrypt trail logs with a customer-managed KMS key"))

            if not t.get("IncludeGlobalServiceEvents"):
                findings.append(Finding(
                    "CloudTrail Global Services Enabled", tname, "HIGH",
                    "IncludeGlobalServiceEvents=False - IAM/STS/CloudFront events won't be captured",
                    "Enable global service event logging on this trail"))

            bucket_name = t.get("S3BucketName")
            if bucket_name:
                s3_for_ct = session.client("s3", region_name=region)
                pab = safe_call(s3_for_ct.get_public_access_block, Bucket=bucket_name)
                if err(pab) and is_true_not_found(pab, "get_public_access_block"):
                    findings.append(Finding(
                        "Publicly Accessible CloudTrail Buckets", bucket_name, "CRITICAL",
                        f"Trail '{tname}' logs to bucket '{bucket_name}', which has no Public Access Block",
                        "Enable all four Block Public Access settings on this bucket immediately"))
                elif is_denied(pab):
                    gaps.append(Finding("CloudTrail Bucket PAB Check Denied", bucket_name, "INFO", pab["__error__"],
                                         "Grant s3:GetBucketPublicAccessBlock for the CloudTrail log bucket"))

                log_resp = safe_call(s3_for_ct.get_bucket_logging, Bucket=bucket_name)
                if not err(log_resp) and "LoggingEnabled" not in log_resp:
                    findings.append(Finding(
                        "CloudTrail S3 Bucket Logging Enabled", bucket_name, "MEDIUM",
                        f"Trail '{tname}' logs to bucket '{bucket_name}', which has no access logging configured",
                        "Enable server access logging on the CloudTrail log bucket for a full audit chain"))
                elif is_denied(log_resp):
                    gaps.append(Finding("CloudTrail Bucket Logging Check Denied", bucket_name, "INFO",
                                         log_resp["__error__"], "Grant s3:GetBucketLogging for the CloudTrail log bucket"))

            status = safe_call(ct.get_trail_status, Name=arn or tname)
            if err(status):
                if is_denied(status):
                    gaps.append(Finding("Trail Status Check Denied", tname, "INFO", status["__error__"],
                                         "Grant cloudtrail:GetTrailStatus to verify logging is active"))
            else:
                if not status.get("IsLogging"):
                    findings.append(Finding(
                        "Trails Not Actively Logging", tname, "CRITICAL",
                        "IsLogging=False - this trail exists but is currently turned off",
                        "Re-enable logging (StartLogging) immediately and investigate why it stopped"))
                else:
                    if t.get("IsMultiRegionTrail"):
                        any_multiregion_logging = True

            sel = safe_call(ct.get_event_selectors, TrailName=arn or tname)
            if not err(sel):
                mgmt_events_logged = any(
                    es.get("ReadWriteType") in ("All", "WriteOnly") or es.get("IncludeManagementEvents")
                    for es in sel.get("EventSelectors", [])
                ) or bool(sel.get("AdvancedEventSelectors"))
                if not mgmt_events_logged:
                    findings.append(Finding(
                        "Trails Not Capturing Management Events", tname, "HIGH",
                        "No event selector captures write/all management events",
                        "Add an event selector that includes management events (ReadWriteType=All)"))

                has_data_events = any(es.get("DataResources") for es in sel.get("EventSelectors", []))
                has_adv_selectors = bool(sel.get("AdvancedEventSelectors"))
                if not has_data_events and not has_adv_selectors:
                    findings.append(Finding(
                        "CloudTrail Data Events", tname, "MEDIUM",
                        "No data event selectors found (e.g. S3 object-level, Lambda invoke logging)",
                        "Consider enabling data events for S3 buckets/Lambda functions holding sensitive CDE data"))
            elif is_denied(sel):
                gaps.append(Finding("Event Selector Check Denied", tname, "INFO", sel["__error__"],
                                     "Grant cloudtrail:GetEventSelectors to verify this control"))

        if not any_multiregion_logging:
            findings.append(Finding(
                "No Actively-Logging Multi-Region Trail Found", "account", "CRITICAL",
                "None of the discovered trails are both multi-region AND currently logging",
                "Ensure at least one multi-region trail is enabled and logging at all times"))

    if lookback_days > 90:
        findings.append(Finding(
            "Requested Lookback Exceeds CloudTrail Event History Retention", "account", "INFO",
            f"--cloudtrail-days={lookback_days} was requested, but lookup_events only retains ~90 days "
            "of management-event history regardless of the requested window",
            "For history beyond 90 days, query Athena/S3 against the trail's delivered log files instead"))

    start = now_utc() - datetime.timedelta(days=min(lookback_days, 90))
    events = []
    try:
        paginator = ct.get_paginator("lookup_events")
        for page in paginator.paginate(StartTime=start, EndTime=now_utc()):
            events.extend(page.get("Events", []))
            if len(events) > 5000:
                break
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "Unknown")
        target = gaps if code in ACCESS_DENIED_CODES else findings
        target.append(Finding("CloudTrail Lookup Failed", "account", "INFO", str(e),
                               "Check cloudtrail:LookupEvents permission"))
        events = []

    scanned[f"CloudTrail Events Examined (last {min(lookback_days, 90)}d)"] = [
        f"{ev.get('EventName')} @ {ev.get('EventTime')}" for ev in events[:500]
    ]

    for ev in events:
        try:
            detail = json.loads(ev.get("CloudTrailEvent", "{}"))
        except json.JSONDecodeError:
            continue
        if detail.get("userIdentity", {}).get("type") == "Root":
            findings.append(Finding(
                "Root Account API Activity Detected", ev.get("EventName"), "CRITICAL",
                f"Root API call at {ev.get('EventTime')}",
                "Investigate immediately; root should not be used for routine API calls"))

    by_actor = {}
    for ev in events:
        name = ev.get("EventName")
        if name not in ("CreateUser", "CreateLoginProfile", "AttachUserPolicy", "CreateAccessKey"):
            continue
        try:
            detail = json.loads(ev.get("CloudTrailEvent", "{}"))
        except json.JSONDecodeError:
            continue
        actor = detail.get("userIdentity", {}).get("arn", "unknown")
        by_actor.setdefault(actor, set()).add(name)

    for actor, calls in by_actor.items():
        if ({"CreateUser", "CreateLoginProfile"} <= calls or {"CreateUser", "AttachUserPolicy"} <= calls
                or {"CreateUser", "CreateAccessKey"} <= calls):
            findings.append(Finding(
                "Possible Backdoor User Creation Pattern", actor, "CRITICAL",
                f"Event sequence observed: {sorted(calls)}",
                "Manually review CloudTrail timeline for this actor immediately"))

    return findings, scanned, gaps
