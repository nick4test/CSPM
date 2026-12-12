import base64
from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found, now_utc,
    _paginate_all, _statements, _has_wildcard_action, _collect_actions,
    ACCESS_DENIED_CODES, NOT_FOUND_CODES, ADMIN_POLICY_NAMES, rule,
)


SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL"}

EXPANDED_PORT_CHECKS = {
    22:    ("SSH", "Unrestricted SSH Access", "CRITICAL"),
    23:    ("Telnet", "Unrestricted Telnet Access", "CRITICAL"),
    3389:  ("RDP", "Unrestricted RDP Access", "CRITICAL"),
    21:    ("FTP", "Unrestricted FTP Access", "HIGH"),
    25:    ("SMTP", "Unrestricted SMTP Access", "HIGH"),
    135:   ("RPC", "Unrestricted RPC Access", "HIGH"),
    137:   ("NetBIOS", "Unrestricted NetBIOS Access", "HIGH"),
    138:   ("NetBIOS", "Unrestricted NetBIOS Access", "HIGH"),
    139:   ("NetBIOS", "Unrestricted NetBIOS Access", "HIGH"),
    445:   ("CIFS/SMB", "Unrestricted CIFS Access", "HIGH"),
    3306:  ("MySQL", "Unrestricted MySQL Database Access", "CRITICAL"),
    5432:  ("PostgreSQL", "Unrestricted PostgreSQL Database Access", "CRITICAL"),
    1433:  ("MSSQL", "Unrestricted MSSQL Database Access", "CRITICAL"),
    1521:  ("Oracle DB", "Unrestricted Oracle Database Access", "CRITICAL"),
    27017: ("MongoDB", "Unrestricted MongoDB Access", "CRITICAL"),
    6379:  ("Redis", "Unrestricted Redis Cache Access", "CRITICAL"),
    11211: ("Memcached", "Unrestricted Memcached Access", "HIGH"),
    9200:  ("OpenSearch", "Unrestricted OpenSearch Access", "HIGH"),
    9300:  ("OpenSearch", "Unrestricted OpenSearch Access", "HIGH"),
    53:    ("DNS", "Unrestricted DNS Access", "MEDIUM"),
    80:    ("HTTP", "Unrestricted HTTP Access", "MEDIUM"),
    443:   ("HTTPS", "Unrestricted HTTPS Access", "LOW"),
}
REMOTE_ADMIN_PORTS = {22, 23, 3389, 5985, 5986}


# ---------------------------------------------------------------------------
# EC2 DOMAIN
# ---------------------------------------------------------------------------

@rule("ec2", order=50, scope="region")
def audit_ec2(session, region):
    ec2 = session.client("ec2", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    instances_resp = safe_call(ec2.describe_instances)
    if err(instances_resp):
        (gaps if is_denied(instances_resp) else findings).append(Finding(
            "Describe Instances Failed", region, "INFO",
            instances_resp["__error__"], "Check ec2:DescribeInstances permission"))
        instances = []
    else:
        instances = [i for r in instances_resp.get("Reservations", []) for i in r.get("Instances", [])]

    scanned["EC2 Instances"] = [i.get("InstanceId") for i in instances]

    for inst in instances:
        iid = inst.get("InstanceId")
        state = inst.get("State", {}).get("Name")
        launch_time = inst.get("LaunchTime")

        http_tokens = inst.get("MetadataOptions", {}).get("HttpTokens", "optional")
        if http_tokens == "optional":
            findings.append(Finding(
                "Instances With IMDSv1 Enabled", iid, "CRITICAL",
                "HttpTokens=optional, allows unauthenticated metadata credential theft via SSRF",
                "Set HttpTokens=required (enforce IMDSv2) on this instance"))

        pub_ip = inst.get("PublicIpAddress")
        if pub_ip:
            findings.append(Finding(
                "Instances With Public IP Address", iid, "HIGH",
                f"PublicIpAddress={pub_ip}",
                "Remove public IP for CDE instances; route via NAT/bastion/load balancer instead"))

        if state == "stopped" and launch_time:
            age_days = (now_utc() - launch_time).days
            if age_days > 90:
                role = inst.get("IamInstanceProfile", {}).get("Arn", "none")
                findings.append(Finding(
                    "Stopped Instances With Stale Role (>90d)", iid, "MEDIUM",
                    f"Stopped, LaunchTime {age_days}d ago, IAM profile={role}",
                    "Review whether instance/profile is still needed; terminate or re-scope role"))

        if inst.get("Monitoring", {}).get("State") != "enabled":
            findings.append(Finding(
                "EC2 Instance Detailed Monitoring", iid, "LOW",
                "Detailed (1-minute) CloudWatch monitoring is not enabled",
                "Enable detailed monitoring for faster visibility into performance/security anomalies"))

        if state == "running" and launch_time:
            run_age_days = (now_utc() - launch_time).days
            if run_age_days > 365:
                findings.append(Finding(
                    "EC2 Instance Too Old", iid, "LOW",
                    f"Running continuously since {launch_time.date()} ({run_age_days}d ago)",
                    "Review whether this instance should be refreshed/replaced via updated AMI or IaC"))

        term_resp = safe_call(ec2.describe_instance_attribute, InstanceId=iid, Attribute="disableApiTermination")
        if err(term_resp):
            if is_denied(term_resp):
                gaps.append(Finding("Termination Protection Check Denied", iid, "INFO", term_resp["__error__"],
                                     "Grant ec2:DescribeInstanceAttribute to verify this control"))
        else:
            if not term_resp.get("DisableApiTermination", {}).get("Value", False) and state == "running":
                findings.append(Finding(
                    "EC2 Instance Termination Protection", iid, "LOW",
                    "DisableApiTermination is not enabled",
                    "Enable termination protection on production instances to prevent accidental deletion"))

        ud_resp = safe_call(ec2.describe_instance_attribute, InstanceId=iid, Attribute="userData")
        if err(ud_resp):
            if is_denied(ud_resp):
                gaps.append(Finding("User-Data Secrets Check Denied", iid, "INFO", ud_resp["__error__"],
                                     "Grant ec2:DescribeInstanceAttribute to verify this control"))
        else:
            ud_val = ud_resp.get("UserData", {}).get("Value")
            if ud_val:
                try:
                    decoded = base64.b64decode(ud_val).decode("utf-8", errors="ignore")
                except Exception:
                    decoded = ""
                hits = [kw for kw in ("aws_secret", "password=", "begin private key")
                        if kw in decoded.lower()]
                if hits:
                    findings.append(Finding(
                        "Instances With Possible Secrets in User-Data", iid, "CRITICAL",
                        f"Matched pattern(s): {hits}",
                        "Remove hardcoded secrets from user-data; use Secrets Manager / SSM Parameter Store"))

    sg_items, sg_err = _paginate_all(ec2, "describe_security_groups", "SecurityGroups")
    sg_ids = [sg.get("GroupId") for sg in sg_items]
    scanned["Security Groups"] = sg_ids
    if sg_err is not None and not sg_items:
        gaps.append(Finding("Describe Security Groups Failed", region, "INFO", str(sg_err),
                             "Check ec2:DescribeSecurityGroups permission"))

    if len(sg_items) > 40:
        findings.append(Finding(
            "Security Group Excessive Counts", region, "LOW",
            f"{len(sg_items)} security groups exist in this region",
            "Review for unused/duplicate groups; large counts increase audit and drift risk"))

    remote_admin_hits = {}

    for sg in sg_items:
        gname = sg.get("GroupName", "")
        gid = sg.get("GroupId")

        if gname == "default":
            has_open_ingress = any(
                any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
                or any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
                for perm in sg.get("IpPermissions", [])
            )
            if has_open_ingress:
                findings.append(Finding(
                    "Default Security Group Unrestricted", gid, "HIGH",
                    "The account/VPC default security group has an open (0.0.0.0/0 or ::/0) ingress rule",
                    "Default SGs should have no rules; move workloads to purpose-specific SGs"))

        if gname.lower().startswith("launch-wizard"):
            findings.append(Finding(
                "Security Group Name Prefixed With 'launch-wizard'", f"{gid} ({gname})", "LOW",
                "Auto-generated launch-wizard SG name suggests it was created ad hoc via the console",
                "Rename following your naming convention and review its rules for unintended scope"))

        for perm in sg.get("IpPermissions", []):
            from_port = perm.get("FromPort")
            to_port = perm.get("ToPort")
            ip_protocol = perm.get("IpProtocol")

            open_sources = []
            for ip_range in perm.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    open_sources.append("0.0.0.0/0 (IPv4)")
            for ip6_range in perm.get("Ipv6Ranges", []):
                if ip6_range.get("CidrIpv6") == "::/0":
                    open_sources.append("::/0 (IPv6)")
            if not open_sources:
                continue

            if ip_protocol == "-1":
                findings.append(Finding(
                    "Unrestricted Security Group Ingress on Uncommon Ports",
                    f"{gid} ({gname})", "CRITICAL",
                    f"ALL protocols/ports open to: {', '.join(open_sources)}",
                    "Restrict to specific protocol/port/source; never allow all traffic from 0.0.0.0/0"))
                continue

            lo = from_port if from_port is not None else 0
            hi = to_port if to_port is not None else 65535
            matched_known_port = False
            for port, (label, check_name, sev) in EXPANDED_PORT_CHECKS.items():
                if lo <= port <= hi:
                    matched_known_port = True
                    findings.append(Finding(
                        check_name, f"{gid} ({gname})", sev,
                        f"Port {port} ({label}) open to: {', '.join(open_sources)}",
                        "Restrict source CIDR to known IP ranges / VPN / bastion only"))
                    if port in REMOTE_ADMIN_PORTS:
                        remote_admin_hits.setdefault(f"{gid} ({gname})", set()).add(f"{port}/{label}")

            if not matched_known_port and (hi - lo) >= 50:
                findings.append(Finding(
                    "Unrestricted Security Group Ingress on Uncommon Ports",
                    f"{gid} ({gname})", "MEDIUM",
                    f"Ports {lo}-{hi} ({ip_protocol}) open to: {', '.join(open_sources)}",
                    "Narrow the port range to only what's required and restrict source CIDR"))

    if remote_admin_hits:
        for sg_label, ports in remote_admin_hits.items():
            findings.append(Finding(
                "Unrestricted Inbound Traffic on Remote Server Administration Ports",
                sg_label, "CRITICAL",
                f"Remote admin port(s) open to the internet: {', '.join(sorted(ports))}",
                "Restrict SSH/RDP/WinRM to a bastion host, VPN CIDR, or Session Manager only"))

    vol_items, vol_err = _paginate_all(ec2, "describe_volumes", "Volumes")
    scanned["EBS Volumes"] = [v.get("VolumeId") for v in vol_items]
    if vol_err is not None and not vol_items:
        gaps.append(Finding("Describe Volumes Failed", region, "INFO", str(vol_err),
                             "Check ec2:DescribeVolumes permission"))
    instance_state_by_id = {i.get("InstanceId"): i.get("State", {}).get("Name") for i in instances}
    for vol in vol_items:
        if not vol.get("Encrypted", False):
            attached = [a.get("InstanceId") for a in vol.get("Attachments", [])]
            findings.append(Finding(
                "Unencrypted EBS Volumes", vol.get("VolumeId"), "HIGH",
                f"Attached to: {attached or 'unattached'}",
                "Snapshot, create encrypted copy, swap volume; enable EBS encryption by default account-wide"))

        stopped_attachments = [a.get("InstanceId") for a in vol.get("Attachments", [])
                                if instance_state_by_id.get(a.get("InstanceId")) == "stopped"]
        if stopped_attachments:
            findings.append(Finding(
                "EBS Volumes Attached To Stopped EC2 Instances", vol.get("VolumeId"), "LOW",
                f"Attached to stopped instance(s): {stopped_attachments} - still billed for storage",
                "Review whether the instance/volume is still needed; detach and snapshot if not"))

    img_items, img_err = _paginate_all(ec2, "describe_images", "Images", Owners=["self"])
    scanned["AMIs (Owned)"] = [img.get("ImageId") for img in img_items]
    if img_err is not None and not img_items:
        gaps.append(Finding("Describe Images Failed", region, "INFO", str(img_err),
                             "Check ec2:DescribeImages permission"))
    for img in img_items:
        attr = safe_call(ec2.describe_image_attribute, ImageId=img["ImageId"], Attribute="launchPermission")
        if err(attr):
            if is_denied(attr):
                gaps.append(Finding("AMI Share Check Denied", img["ImageId"], "INFO", attr["__error__"],
                                     "Grant ec2:DescribeImageAttribute to verify this control"))
        else:
            ext = [p.get("UserId") for p in attr.get("LaunchPermissions", []) if p.get("UserId")]
            if ext:
                findings.append(Finding(
                    "AMIs Shared With External Accounts", img["ImageId"], "HIGH",
                    f"LaunchPermissions granted to: {ext}",
                    "Remove external launch permission unless explicitly authorized"))

    snap_items, snap_err = _paginate_all(ec2, "describe_snapshots", "Snapshots", OwnerIds=["self"])
    scanned["EBS Snapshots (Owned)"] = [s.get("SnapshotId") for s in snap_items]
    if snap_err is not None and not snap_items:
        gaps.append(Finding("Describe Snapshots Failed", region, "INFO", str(snap_err),
                             "Check ec2:DescribeSnapshots permission"))
    for snap in snap_items:
        attr = safe_call(ec2.describe_snapshot_attribute, SnapshotId=snap["SnapshotId"],
                          Attribute="createVolumePermission")
        if err(attr):
            if is_denied(attr):
                gaps.append(Finding("Snapshot Share Check Denied", snap["SnapshotId"], "INFO", attr["__error__"],
                                     "Grant ec2:DescribeSnapshotAttribute to verify this control"))
        else:
            ext = [p.get("UserId") or p.get("Group") for p in attr.get("CreateVolumePermissions", [])]
            if ext:
                findings.append(Finding(
                    "EBS Snapshots Shared Externally", snap["SnapshotId"], "HIGH",
                    f"createVolumePermission grants: {ext}",
                    "Remove external share unless explicitly authorized (covert backup theft risk)"))

    serial_resp = safe_call(ec2.get_serial_console_access_status)
    if not err(serial_resp) and serial_resp.get("SerialConsoleAccessEnabled"):
        findings.append(Finding(
            "EC2 Serial Console Access Enabled", "account-setting", "MEDIUM",
            "SerialConsoleAccessEnabled=true, bypasses normal SSH/RDP controls",
            "Disable serial console access unless there is an explicit operational need"))
    elif is_denied(serial_resp):
        gaps.append(Finding("Serial Console Check Denied", region, "INFO", serial_resp["__error__"],
                             "Grant ec2:GetSerialConsoleAccessStatus to verify this control"))

    kp_resp = safe_call(ec2.describe_key_pairs)
    kp_names = []
    if not err(kp_resp):
        kp_names = [kp.get("KeyName") for kp in kp_resp.get("KeyPairs", [])]
        used_keys = {i.get("KeyName") for i in instances if i.get("KeyName")}
        for kname in kp_names:
            if kname not in used_keys:
                findings.append(Finding(
                    "Key Pairs Not Associated With Any Running Instance", kname, "LOW",
                    "Key pair exists but is not attached to any currently described instance",
                    "Confirm key is still needed; remove if orphaned/lost"))
    elif is_denied(kp_resp):
        gaps.append(Finding("Key Pairs Check Denied", region, "INFO", kp_resp["__error__"],
                             "Grant ec2:DescribeKeyPairs to verify this control"))
    scanned["EC2 Key Pairs"] = kp_names

    eip_resp = safe_call(ec2.describe_addresses)
    eip_list = [] if err(eip_resp) else eip_resp.get("Addresses", [])
    scanned["Elastic IPs"] = [a.get("PublicIp") for a in eip_list]
    if err(eip_resp) and is_denied(eip_resp):
        gaps.append(Finding("Describe Addresses Denied", region, "INFO", eip_resp["__error__"],
                             "Grant ec2:DescribeAddresses to verify this control"))
    for a in eip_list:
        if not a.get("InstanceId") and not a.get("NetworkInterfaceId"):
            findings.append(Finding(
                "EC2-VPC Elastic IP Address Limit", a.get("PublicIp"), "LOW",
                "Elastic IP is allocated but not associated with any instance/ENI",
                "Release unused Elastic IPs to avoid unnecessary charges and reduce unused attack surface"))

    eni_items, eni_err = _paginate_all(ec2, "describe_network_interfaces", "NetworkInterfaces")
    scanned["Network Interfaces"] = [e.get("NetworkInterfaceId") for e in eni_items]
    if eni_err is not None and not eni_items:
        gaps.append(Finding("Describe Network Interfaces Failed", region, "INFO", str(eni_err),
                             "Check ec2:DescribeNetworkInterfaces permission"))
    for eni in eni_items:
        if eni.get("Status") == "available":
            findings.append(Finding(
                "Unused Elastic Network Interfaces", eni.get("NetworkInterfaceId"), "LOW",
                f"Status=available (unattached), VPC={eni.get('VpcId')}",
                "Delete unused ENIs; they can indicate orphaned resources or leftover attack surface"))

    if not instances:
        findings.append(Finding("No Instances Found", region, "INFO", "Zero EC2 instances in this region", "-"))

    return findings, scanned, gaps
