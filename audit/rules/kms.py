import json
from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found, now_utc,
    _paginate_all, _statements, _has_wildcard_action, _collect_actions,
    ACCESS_DENIED_CODES, NOT_FOUND_CODES, ADMIN_POLICY_NAMES, rule,
)


# ---------------------------------------------------------------------------
# KMS DOMAIN
# ---------------------------------------------------------------------------

@rule("kms", order=20, scope="global", label="KMS+Secrets", needs_org=True)
def audit_kms(session, org_account_ids, region):
    kms = session.client("kms", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    keys, k_err = _paginate_all(kms, "list_keys", "Keys")
    if k_err is not None and not keys:
        gaps.append(Finding("List Keys Failed", "account", "INFO", str(k_err), "Check kms:ListKeys permission"))
        return findings, scanned, gaps

    scanned["KMS Keys"] = [k["KeyId"] for k in keys]
    cmk_count = 0

    for k in keys:
        key_id = k["KeyId"]
        desc = safe_call(kms.describe_key, KeyId=key_id)
        if err(desc):
            if is_denied(desc):
                gaps.append(Finding("Describe Key Denied", key_id, "INFO", desc["__error__"],
                                     "Grant kms:DescribeKey to verify this key"))
            continue
        meta = desc.get("KeyMetadata", {})
        manager = meta.get("KeyManager")
        state = meta.get("KeyState")

        if state == "PendingDeletion":
            findings.append(Finding(
                "Keys Scheduled for Deletion", key_id, "CRITICAL",
                f"DeletionDate={meta.get('DeletionDate')}",
                "Cancel deletion immediately if data is still required"))

        if manager != "CUSTOMER":
            continue
        cmk_count += 1

        rot = safe_call(kms.get_key_rotation_status, KeyId=key_id)
        if not err(rot):
            if not rot.get("KeyRotationEnabled", False):
                findings.append(Finding(
                    "CMKs Without Automatic Rotation Enabled", key_id, "HIGH",
                    "KeyRotationEnabled=False",
                    "Enable automatic annual key rotation (PCI-DSS Req 3.7)"))
        elif is_denied(rot):
            gaps.append(Finding("Key Rotation Check Denied", key_id, "INFO", rot["__error__"],
                                 "Grant kms:GetKeyRotationStatus to verify this control"))

        policy_resp = safe_call(kms.get_key_policy, KeyId=key_id, PolicyName="default")
        if err(policy_resp):
            if is_denied(policy_resp):
                gaps.append(Finding("Key Policy Check Denied", key_id, "INFO", policy_resp["__error__"],
                                     "Grant kms:GetKeyPolicy to verify this control"))
        else:
            try:
                doc = json.loads(policy_resp.get("Policy", "{}"))
            except json.JSONDecodeError:
                doc = {}
            wildcard = False
            external_decrypt = set()
            for stmt in _statements(doc):
                if stmt.get("Effect") != "Allow":
                    continue
                principal = stmt.get("Principal", {})
                if principal == "*":
                    wildcard = True
                aws_p = principal.get("AWS") if isinstance(principal, dict) else None
                arns = [aws_p] if isinstance(aws_p, str) else (aws_p or [])
                actions = stmt.get("Action", [])
                if isinstance(actions, str):
                    actions = [actions]
                decrypt_granted = any(a.lower() in ("kms:decrypt", "kms:*") for a in actions)
                for arn in arns:
                    if arn == "*":
                        wildcard = True
                        continue
                    if "arn:aws:iam::" in arn:
                        acct = arn.split("::")[1].split(":")[0]
                        if org_account_ids and acct not in org_account_ids and decrypt_granted:
                            external_decrypt.add(acct)

            if wildcard:
                findings.append(Finding(
                    "Key Policies With Wildcard Principal", key_id, "CRITICAL",
                    "Key policy Principal == *",
                    "Restrict Principal to specific account/role ARNs"))
            if external_decrypt:
                findings.append(Finding(
                    "Keys With Cross-Account Decrypt Permission", key_id, "CRITICAL",
                    f"kms:Decrypt granted to: {sorted(external_decrypt)}",
                    "Revoke external decrypt access unless explicitly authorized"))

    if cmk_count == 0:
        findings.append(Finding("No Customer-Managed Keys Found", "account", "INFO",
                                 "All keys are AWS-managed or zero keys exist", "-"))

    sm = session.client("secretsmanager", region_name=region)
    secrets, s_err = _paginate_all(sm, "list_secrets", "SecretList")
    scanned["Secrets Manager Secrets"] = [s.get("Name") for s in secrets]
    if s_err is not None and not secrets:
        gaps.append(Finding("List Secrets Failed", "account", "INFO", str(s_err),
                             "Check secretsmanager:ListSecrets permission"))
    for s in secrets:
        kms_id = s.get("KmsKeyId", "aws/secretsmanager")
        if kms_id in (None, "aws/secretsmanager"):
            findings.append(Finding(
                "Secrets Not Using a Customer-Managed Key", s.get("Name"), "MEDIUM",
                "Encrypted with default aws/secretsmanager key",
                "Re-encrypt with a CMK for full key-management accountability"))

    return findings, scanned, gaps
