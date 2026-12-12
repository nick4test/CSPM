from botocore.exceptions import ClientError
from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found, now_utc,
    _paginate_all, _statements, _has_wildcard_action, _collect_actions,
    ACCESS_DENIED_CODES, NOT_FOUND_CODES, ADMIN_POLICY_NAMES, rule,
)


# ---------------------------------------------------------------------------
# ACM DOMAIN
# ---------------------------------------------------------------------------

@rule("acm", order=80, scope="region")
def audit_acm(session, region):
    acm = session.client("acm", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    certs, c_err = _paginate_all(acm, "list_certificates", "CertificateSummaryList")
    scanned["ACM Certificates"] = [c.get("DomainName") for c in certs]
    if c_err is not None and not certs:
        (gaps if isinstance(c_err, ClientError) and
         c_err.response.get("Error", {}).get("Code") in ACCESS_DENIED_CODES else findings).append(Finding(
            "List Certificates Failed", region, "INFO", str(c_err), "Check acm:ListCertificates permission"))

    now = now_utc()
    for c in certs:
        arn = c.get("CertificateArn")
        domain = c.get("DomainName")
        status = c.get("Status")

        if status == "EXPIRED":
            findings.append(Finding(
                "ACM Certificate Expired", domain, "HIGH",
                f"Certificate {arn} is EXPIRED and still present in ACM",
                "Renew or remove the expired certificate; confirm nothing still references it"))

    return findings, scanned, gaps
