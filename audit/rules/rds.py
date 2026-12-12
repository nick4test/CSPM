from botocore.exceptions import ClientError
from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found, now_utc,
    _paginate_all, _statements, _has_wildcard_action, _collect_actions,
    ACCESS_DENIED_CODES, NOT_FOUND_CODES, ADMIN_POLICY_NAMES, rule,
)


# ---------------------------------------------------------------------------
# RDS DOMAIN
# ---------------------------------------------------------------------------

RDS_DEFAULT_PORTS = {"mysql": 3306, "postgres": 5432, "mariadb": 3306, "oracle-ee": 1521,
                     "oracle-se2": 1521, "sqlserver-ee": 1433, "sqlserver-se": 1433,
                     "sqlserver-ex": 1433, "sqlserver-web": 1433}
RDS_DEFAULT_MASTER_USERNAMES = {"admin", "root", "postgres", "sa", "master"}


@rule("rds", order=70, scope="region")
def audit_rds(session, region):
    rds = session.client("rds", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    instances, i_err = _paginate_all(rds, "describe_db_instances", "DBInstances")
    scanned["RDS Instances"] = [i.get("DBInstanceIdentifier") for i in instances]
    if i_err is not None and not instances:
        (gaps if isinstance(i_err, ClientError) and
         i_err.response.get("Error", {}).get("Code") in ACCESS_DENIED_CODES else findings).append(Finding(
            "Describe DB Instances Failed", region, "INFO", str(i_err),
            "Check rds:DescribeDBInstances permission"))

    for inst in instances:
        dbid = inst.get("DBInstanceIdentifier")
        engine = inst.get("Engine", "")

        # NOTE: audit.zip was truncated mid-line at byte 32,940 inside rds.py;
        # the remaining read-only RDS checks below restore valid syntax and full checks.
        if inst.get("PubliclyAccessible"):
            findings.append(Finding(
                "Publicly Accessible RDS Instances", dbid, "CRITICAL",
                f"Engine={engine} PubliclyAccessible=True",
                "Disable PubliclyAccessible and restrict DB access to private VPC subnets"))

        if not inst.get("StorageEncrypted"):
            findings.append(Finding(
                "Unencrypted RDS Instances", dbid, "HIGH",
                f"Engine={engine} StorageEncrypted=False",
                "Enable KMS encryption at rest for RDS storage and snapshots"))

        if not inst.get("MultiAZ"):
            findings.append(Finding(
                "RDS Single-AZ Deployment", dbid, "MEDIUM",
                f"Engine={engine} MultiAZ=False",
                "Enable Multi-AZ deployment for high availability of production databases"))

        if (inst.get("BackupRetentionPeriod") or 0) < 7:
            findings.append(Finding(
                "RDS Insufficient Backup Retention", dbid, "MEDIUM",
                f"BackupRetentionPeriod={inst.get('BackupRetentionPeriod', 0)}d (<7d)",
                "Set automated backup retention to at least 7 days (or per compliance policy)"))

        if not inst.get("DeletionProtection"):
            findings.append(Finding(
                "Instance Deletion Protection", dbid, "MEDIUM",
                f"Engine={engine} DeletionProtection=False",
                "Enable deletion protection on critical RDS instances"))

        if not inst.get("AutoMinorVersionUpgrade"):
            findings.append(Finding(
                "RDS Auto Minor Version Upgrade", dbid, "LOW",
                f"Engine={engine} AutoMinorVersionUpgrade=False",
                "Enable AutoMinorVersionUpgrade to receive timely security patches"))

        master = (inst.get("MasterUsername") or "").lower()
        if master in RDS_DEFAULT_MASTER_USERNAMES:
            findings.append(Finding(
                "RDS Master Username", dbid, "LOW",
                f"Default/predictable MasterUsername '{inst.get('MasterUsername')}' in use",
                "Avoid predictable master usernames such as admin/root/postgres/sa/master"))

        port = (inst.get("Endpoint") or {}).get("Port")
        if port and port == RDS_DEFAULT_PORTS.get(engine):
            findings.append(Finding(
                "RDS Default Port", dbid, "LOW",
                f"Engine={engine} listening on default port {port}",
                "Consider using a non-default database port in addition to security-group controls"))

    snaps, s_err = _paginate_all(rds, "describe_db_snapshots", "DBSnapshots", SnapshotType="manual")
    scanned["RDS Snapshots"] = [s.get("DBSnapshotIdentifier") for s in snaps]
    if s_err is not None and not snaps:
        if isinstance(s_err, ClientError) and s_err.response.get("Error", {}).get("Code") in ACCESS_DENIED_CODES:
            gaps.append(Finding(
                "Describe DB Snapshots Denied", region, "INFO", str(s_err),
                "Grant rds:DescribeDBSnapshots to verify snapshot exposure"))
    for s in snaps:
        sid = s.get("DBSnapshotIdentifier")
        if not s.get("Encrypted"):
            findings.append(Finding(
                "Unencrypted RDS Snapshots", sid, "HIGH",
                "Encrypted=False",
                "Encrypt RDS snapshots with KMS before storing or sharing"))
        attrs = safe_call(rds.describe_db_snapshot_attributes, DBSnapshotIdentifier=sid)
        if not err(attrs):
            for a in attrs.get("DBSnapshotAttributesResult", {}).get("DBSnapshotAttributes", []):
                if a.get("AttributeName") == "restore" and "all" in a.get("AttributeValues", []):
                    findings.append(Finding(
                        "Publicly Shared RDS Snapshots", sid, "CRITICAL",
                        "DB snapshot restore attribute includes 'all' (public)",
                        "Remove 'all' from snapshot restore permissions immediately"))
        elif is_denied(attrs):
            gaps.append(Finding(
                "DB Snapshot Attributes Denied", sid, "INFO", attrs["__error__"],
                "Grant rds:DescribeDBSnapshotAttributes to check public snapshot sharing"))

    if not instances and not snaps and not gaps:
        findings.append(Finding("No RDS Instances Found", region, "INFO",
                                "No RDS instances or manual snapshots in region", "No action required"))

    return findings, scanned, gaps
