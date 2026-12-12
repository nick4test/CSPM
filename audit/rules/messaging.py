import json
from botocore.exceptions import ClientError
from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found, now_utc,
    _paginate_all, _statements, _has_wildcard_action, _collect_actions,
    ACCESS_DENIED_CODES, NOT_FOUND_CODES, ADMIN_POLICY_NAMES, rule,
)


# ---------------------------------------------------------------------------
# MESSAGING DOMAIN (SNS + SQS)
# ---------------------------------------------------------------------------

@rule("messaging", order=110, scope="region", needs_org=True)
def audit_messaging(session, org_account_ids, region):
    sns = session.client("sns", region_name=region)
    sqs = session.client("sqs", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    topics, t_err = _paginate_all(sns, "list_topics", "Topics")
    scanned["SNS Topics"] = [t.get("TopicArn") for t in topics]
    if t_err is not None and not topics:
        (gaps if isinstance(t_err, ClientError) and
         t_err.response.get("Error", {}).get("Code") in ACCESS_DENIED_CODES else findings).append(Finding(
            "List SNS Topics Failed", region, "INFO", str(t_err), "Check sns:ListTopics permission"))

    for t in topics:
        arn = t.get("TopicArn")
        attrs = safe_call(sns.get_topic_attributes, TopicArn=arn)
        if err(attrs):
            if is_denied(attrs):
                gaps.append(Finding("SNS Topic Attributes Denied", arn, "INFO", attrs["__error__"],
                                     "Grant sns:GetTopicAttributes"))
            continue
        a = attrs.get("Attributes", {})
        if not a.get("KmsMasterKeyId"):
            findings.append(Finding(
                "SNS Topic Encrypted With KMS Customer Master Keys", arn, "MEDIUM",
                "No KmsMasterKeyId set on this topic",
                "Enable server-side encryption with a CMK for this topic"))

        policy_raw = a.get("Policy")
        if policy_raw:
            try:
                doc = json.loads(policy_raw)
            except json.JSONDecodeError:
                doc = {}
            for stmt in _statements(doc):
                if stmt.get("Effect") != "Allow":
                    continue
                principal = stmt.get("Principal")
                is_wild = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"]))
                if is_wild:
                    findings.append(Finding(
                        "SNS Topic Exposed", arn, "HIGH",
                        "Policy has an Allow statement with Principal == *",
                        "Restrict the topic policy to specific accounts/roles"))
                aws_p = principal.get("AWS") if isinstance(principal, dict) else None
                arns = [aws_p] if isinstance(aws_p, str) else (aws_p or [])
                for parn in arns:
                    if parn != "*" and "arn:aws:iam::" in parn:
                        acct = parn.split("::")[1].split(":")[0]
                        if org_account_ids and acct not in org_account_ids:
                            findings.append(Finding(
                                "SNS Cross Account Access", arn, "HIGH",
                                f"Policy grants access to non-org account {acct}",
                                "Verify intent; restrict to org accounts only"))

    queue_urls_resp = safe_call(sqs.list_queues)
    queue_urls = [] if err(queue_urls_resp) else queue_urls_resp.get("QueueUrls", [])
    if err(queue_urls_resp) and is_denied(queue_urls_resp):
        gaps.append(Finding("List SQS Queues Denied", region, "INFO", queue_urls_resp["__error__"],
                             "Grant sqs:ListQueues permission"))
    scanned["SQS Queues"] = queue_urls

    for qurl in queue_urls:
        attrs = safe_call(sqs.get_queue_attributes, QueueUrl=qurl, AttributeNames=["All"])
        if err(attrs):
            if is_denied(attrs):
                gaps.append(Finding("SQS Queue Attributes Denied", qurl, "INFO", attrs["__error__"],
                                     "Grant sqs:GetQueueAttributes"))
            continue
        a = attrs.get("Attributes", {})
        if not a.get("KmsMasterKeyId") and not a.get("SqsManagedSseEnabled") == "true":
            findings.append(Finding(
                "SQS Encrypted With KMS Customer Master Keys", qurl, "MEDIUM",
                "No KmsMasterKeyId and SqsManagedSseEnabled is not true",
                "Enable server-side encryption (SSE-KMS preferred) on this queue"))

        policy_raw = a.get("Policy")
        if policy_raw:
            try:
                doc = json.loads(policy_raw)
            except json.JSONDecodeError:
                doc = {}
            for stmt in _statements(doc):
                if stmt.get("Effect") != "Allow":
                    continue
                principal = stmt.get("Principal")
                is_wild = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"]))
                if is_wild:
                    findings.append(Finding(
                        "SQS Queue Exposed", qurl, "HIGH",
                        "Policy has an Allow statement with Principal == *",
                        "Restrict the queue policy to specific accounts/roles"))

    if not topics:
        findings.append(Finding("No SNS Topics Found", region, "INFO", "Zero SNS topics in this region", "-"))
    if not queue_urls:
        findings.append(Finding("No SQS Queues Found", region, "INFO", "Zero SQS queues in this region", "-"))

    return findings, scanned, gaps
