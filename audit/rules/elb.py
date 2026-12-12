from botocore.exceptions import ClientError
from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found, now_utc,
    _paginate_all, _statements, _has_wildcard_action, _collect_actions,
    ACCESS_DENIED_CODES, NOT_FOUND_CODES, ADMIN_POLICY_NAMES, rule,
)


# ---------------------------------------------------------------------------
# ELB DOMAIN
# ---------------------------------------------------------------------------

INSECURE_ELB_POLICIES = {
    "ELBSecurityPolicy-TLS-1-0-2015-04", "ELBSecurityPolicy-2015-05",
    "ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-TLS-1-1-2017-01",
}


@rule("elb", order=60, scope="region")
def audit_elb(session, region):
    elbv2 = session.client("elbv2", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    lbs, lb_err = _paginate_all(elbv2, "describe_load_balancers", "LoadBalancers")
    scanned["Load Balancers (ELBv2)"] = [lb.get("LoadBalancerName") for lb in lbs]
    if lb_err is not None and not lbs:
        (gaps if isinstance(lb_err, ClientError) and
         lb_err.response.get("Error", {}).get("Code") in ACCESS_DENIED_CODES else findings).append(Finding(
            "Describe Load Balancers Failed", region, "INFO", str(lb_err),
            "Check elasticloadbalancing:DescribeLoadBalancers permission"))

    for lb in lbs:
        lb_arn = lb.get("LoadBalancerArn")
        lb_name = lb.get("LoadBalancerName")
        lb_type = lb.get("Type")

        if lb.get("Scheme") == "internet-facing":
            findings.append(Finding(
                "Internet Facing ELBv2 Load Balancers", lb_name, "MEDIUM",
                f"Type={lb_type}, VPC={lb.get('VpcId')}",
                "Confirm this load balancer is intended to be public; restrict via SG/WAF if it fronts a CDE workload"))

        attrs = safe_call(elbv2.describe_load_balancer_attributes, LoadBalancerArn=lb_arn)
        if not err(attrs):
            attr_map = {a["Key"]: a["Value"] for a in attrs.get("Attributes", [])}
            if attr_map.get("access_logs.s3.enabled") != "true":
                findings.append(Finding(
                    "ELBv2 Access Log", lb_name, "MEDIUM",
                    "access_logs.s3.enabled is not true",
                    "Enable access logging to an S3 bucket for this load balancer (PCI-DSS Req 10.2)"))
            if attr_map.get("deletion_protection.enabled") != "true":
                findings.append(Finding(
                    "ELBv2 Elastic Load Balancing Deletion Protection", lb_name, "LOW",
                    "deletion_protection.enabled is not true",
                    "Enable deletion protection on production load balancers to prevent accidental removal"))
            if lb_type == "network" and attr_map.get("load_balancing.cross_zone.enabled") != "true":
                findings.append(Finding(
                    "ELB Cross-Zone Load Balancing Enabled", lb_name, "LOW",
                    "load_balancing.cross_zone.enabled is not true",
                    "Enable cross-zone load balancing for more even traffic distribution across AZs"))
        elif is_denied(attrs):
            gaps.append(Finding("LB Attributes Check Denied", lb_name, "INFO", attrs["__error__"],
                                 "Grant elasticloadbalancing:DescribeLoadBalancerAttributes"))

        listeners = safe_call(elbv2.describe_listeners, LoadBalancerArn=lb_arn)
        if err(listeners):
            if is_denied(listeners):
                gaps.append(Finding("Listener Check Denied", lb_name, "INFO", listeners["__error__"],
                                     "Grant elasticloadbalancing:DescribeListeners"))
            continue
        for listener in listeners.get("Listeners", []):
            protocol = listener.get("Protocol")
            port = listener.get("Port")
            policy = listener.get("SslPolicy")

            if protocol == "HTTP" and lb_type == "application":
                findings.append(Finding(
                    "Enable HTTP to HTTPS Redirect for Application Load Balancers",
                    f"{lb_name} (port {port})", "MEDIUM",
                    "Listener accepts plain HTTP with no visible redirect action",
                    "Add an HTTPS redirect action on the HTTP listener, or remove it entirely"))

            if protocol in ("HTTPS", "TLS"):
                if not policy:
                    findings.append(Finding(
                        "ELBv2 ALB Security Policy" if lb_type == "application" else "ELBv2 NLB Listener Security",
                        f"{lb_name} (port {port})", "MEDIUM",
                        "TLS listener has no SslPolicy set",
                        "Attach a current ELB security policy (e.g. ELBSecurityPolicy-TLS13-1-2-2021-06)"))
                elif policy in INSECURE_ELB_POLICIES:
                    findings.append(Finding(
                        "ELBv2 ALB Security Policy" if lb_type == "application" else "ELBv2 NLB Listener Security",
                        f"{lb_name} (port {port})", "HIGH",
                        f"SslPolicy={policy} allows outdated TLS 1.0/1.1",
                        "Upgrade to a modern policy such as ELBSecurityPolicy-TLS13-1-2-2021-06"))

    tgs, tg_err = _paginate_all(elbv2, "describe_target_groups", "TargetGroups")
    scanned["Target Groups"] = [tg.get("TargetGroupName") for tg in tgs]
    if tg_err is not None and not tgs:
        gaps.append(Finding("Describe Target Groups Failed", region, "INFO", str(tg_err),
                             "Check elasticloadbalancing:DescribeTargetGroups permission"))
    for tg in tgs:
        tg_arn = tg.get("TargetGroupArn")
        tg_name = tg.get("TargetGroupName")
        health = safe_call(elbv2.describe_target_health, TargetGroupArn=tg_arn)
        if err(health):
            if is_denied(health):
                gaps.append(Finding("Target Health Check Denied", tg_name, "INFO", health["__error__"],
                                     "Grant elasticloadbalancing:DescribeTargetHealth"))
            continue
        healthy = [d for d in health.get("TargetHealthDescriptions", [])
                   if d.get("TargetHealth", {}).get("State") == "healthy"]
        if len(healthy) < 2:
            findings.append(Finding(
                "ELBv2 Minimum Number of EC2 Target Instances", tg_name, "MEDIUM",
                f"Only {len(healthy)} healthy target(s) registered",
                "Register at least 2 healthy targets across AZs for availability and failover"))

    if not lbs:
        findings.append(Finding("No Load Balancers Found", region, "INFO", "Zero ELBv2 load balancers in this region", "-"))

    return findings, scanned, gaps
