import json
from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found, now_utc,
    _paginate_all, _statements, _has_wildcard_action, _collect_actions,
    ACCESS_DENIED_CODES, NOT_FOUND_CODES, ADMIN_POLICY_NAMES, rule,
)


# ---------------------------------------------------------------------------
# NETWORK DOMAIN
# ---------------------------------------------------------------------------

@rule("network", order=90, scope="region", needs_org=True)
def audit_network(session, org_account_ids, region):
    ec2 = session.client("ec2", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    vpcs_resp = safe_call(ec2.describe_vpcs)
    vpcs = [] if err(vpcs_resp) else vpcs_resp.get("Vpcs", [])
    if err(vpcs_resp) and is_denied(vpcs_resp):
        gaps.append(Finding("Describe VPCs Denied", region, "INFO", vpcs_resp["__error__"],
                             "Grant ec2:DescribeVpcs to verify this domain"))
    scanned["VPCs"] = [v.get("VpcId") for v in vpcs]

    for vpc in vpcs:
        vpc_id = vpc.get("VpcId")
        name_tag = next((t["Value"] for t in vpc.get("Tags", []) if t["Key"] == "Name"), None)
        if not name_tag:
            findings.append(Finding(
                "VPC Naming Conventions", vpc_id, "LOW",
                "VPC has no 'Name' tag set",
                "Tag all VPCs with a descriptive Name for audit and inventory clarity"))

    fl_resp = safe_call(ec2.describe_flow_logs)
    flow_logs = [] if err(fl_resp) else fl_resp.get("FlowLogs", [])
    if err(fl_resp):
        if is_denied(fl_resp):
            gaps.append(Finding("Describe Flow Logs Denied", region, "INFO", fl_resp["__error__"],
                                 "Grant ec2:DescribeFlowLogs to verify this control"))
    scanned["VPC Flow Logs"] = [f.get("FlowLogId") for f in flow_logs]

    vpcs_with_flow_logs = {f.get("ResourceId") for f in flow_logs if f.get("FlowLogStatus") == "ACTIVE"}
    for vpc in vpcs:
        vpc_id = vpc.get("VpcId")
        if vpc_id not in vpcs_with_flow_logs:
            findings.append(Finding(
                "VPC Flow Logs Enabled", vpc_id, "HIGH",
                "No ACTIVE flow log found for this VPC",
                "Enable VPC Flow Logs to CloudWatch Logs or S3 (PCI-DSS Req 10.2 network visibility)"))

    nacl_resp = safe_call(ec2.describe_network_acls)
    nacls = [] if err(nacl_resp) else nacl_resp.get("NetworkAcls", [])
    if err(nacl_resp) and is_denied(nacl_resp):
        gaps.append(Finding("Describe Network ACLs Denied", region, "INFO", nacl_resp["__error__"],
                             "Grant ec2:DescribeNetworkAcls to verify this control"))
    scanned["Network ACLs"] = [n.get("NetworkAclId") for n in nacls]

    for nacl in nacls:
        nacl_id = nacl.get("NetworkAclId")
        for entry in nacl.get("Entries", []):
            if entry.get("RuleAction") != "allow":
                continue
            cidr = entry.get("CidrBlock") or entry.get("Ipv6CidrBlock")
            if cidr not in ("0.0.0.0/0", "::/0"):
                continue
            port_range = entry.get("PortRange")
            is_all_traffic = entry.get("Protocol") == "-1" or port_range is None
            direction = "Outbound" if entry.get("Egress") else "Inbound"
            check_name = f"Unrestricted Network ACL {direction} Traffic"
            findings.append(Finding(
                check_name, nacl_id,
                "HIGH" if is_all_traffic else "MEDIUM",
                f"Rule #{entry.get('RuleNumber')} ALLOWs {'all traffic' if is_all_traffic else f'ports {port_range}'} "
                f"{'to' if entry.get('Egress') else 'from'} {cidr}",
                "Scope NACL rules to specific ports/CIDRs; NACLs are a second layer of defense behind SGs"))

    rt_resp = safe_call(ec2.describe_route_tables)
    route_tables = [] if err(rt_resp) else rt_resp.get("RouteTables", [])
    if err(rt_resp) and is_denied(rt_resp):
        gaps.append(Finding("Describe Route Tables Denied", region, "INFO", rt_resp["__error__"],
                             "Grant ec2:DescribeRouteTables to verify this control"))
    scanned["Route Tables"] = [rt.get("RouteTableId") for rt in route_tables]

    peer_resp = safe_call(ec2.describe_vpc_peering_connections)
    peerings = [] if err(peer_resp) else peer_resp.get("VpcPeeringConnections", [])
    if err(peer_resp) and is_denied(peer_resp):
        gaps.append(Finding("Describe VPC Peering Connections Denied", region, "INFO", peer_resp["__error__"],
                             "Grant ec2:DescribeVpcPeeringConnections to verify this control"))
    scanned["VPC Peering Connections"] = [p.get("VpcPeeringConnectionId") for p in peerings]

    for p in peerings:
        if p.get("Status", {}).get("Code") != "active":
            continue
        accepter_owner = p.get("AccepterVpcInfo", {}).get("OwnerId")
        requester_owner = p.get("RequesterVpcInfo", {}).get("OwnerId")
        for owner, role in ((accepter_owner, "Accepter"), (requester_owner, "Requester")):
            if owner and org_account_ids and owner not in org_account_ids:
                findings.append(Finding(
                    "VPC Peering Connections To Accounts Outside AWS Organization",
                    p.get("VpcPeeringConnectionId"), "HIGH",
                    f"{role} account {owner} is outside the provided org account list",
                    "Verify this peering relationship is intentional and still required"))

    ep_resp = safe_call(ec2.describe_vpc_endpoints)
    endpoints = [] if err(ep_resp) else ep_resp.get("VpcEndpoints", [])
    if err(ep_resp) and is_denied(ep_resp):
        gaps.append(Finding("Describe VPC Endpoints Denied", region, "INFO", ep_resp["__error__"],
                             "Grant ec2:DescribeVpcEndpoints to verify this control"))
    scanned["VPC Endpoints"] = [e.get("VpcEndpointId") for e in endpoints]

    for ep in endpoints:
        policy_doc = ep.get("PolicyDocument")
        if not policy_doc:
            continue
        try:
            doc = json.loads(policy_doc)
        except (json.JSONDecodeError, TypeError):
            continue
        for stmt in _statements(doc):
            if stmt.get("Effect") != "Allow":
                continue
            principal = stmt.get("Principal")
            is_wild = principal == "*" or (isinstance(principal, dict) and principal.get("AWS") in ("*", ["*"]))
            if is_wild:
                findings.append(Finding(
                    "VPC Endpoint Exposed", ep.get("VpcEndpointId"), "HIGH",
                    f"Endpoint policy ({ep.get('ServiceName')}) has an Allow statement with Principal == *",
                    "Restrict the endpoint policy to specific account/role principals"))
            aws_p = principal.get("AWS") if isinstance(principal, dict) else None
            arns = [aws_p] if isinstance(aws_p, str) else (aws_p or [])
            for arn in arns:
                if arn != "*" and "arn:aws:iam::" in arn:
                    acct = arn.split("::")[1].split(":")[0]
                    if org_account_ids and acct not in org_account_ids:
                        findings.append(Finding(
                            "VPC Endpoint Cross Account Access", ep.get("VpcEndpointId"), "HIGH",
                            f"Endpoint policy grants access to non-org account {acct}",
                            "Verify intent; restrict endpoint policy to org accounts only"))

    if not vpcs:
        findings.append(Finding("No VPCs Found", region, "INFO", "Zero VPCs in this region", "-"))

    return findings, scanned, gaps
