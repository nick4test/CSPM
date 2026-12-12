from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found, now_utc,
    _paginate_all, _statements, _has_wildcard_action, _collect_actions,
    ACCESS_DENIED_CODES, NOT_FOUND_CODES, ADMIN_POLICY_NAMES, rule,
)


# ---------------------------------------------------------------------------
# IAM DOMAIN
# ---------------------------------------------------------------------------

DANGEROUS_COMBO_ACTIONS = {
    "iam:passrole", "iam:createpolicyversion", "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy", "iam:attachrolepolicy", "iam:putuserpolicy",
    "iam:putrolepolicy", "iam:createaccesskey", "iam:updateassumerolepolicy",
    "lambda:createfunction", "lambda:invokefunction", "sts:assumerole",
    "ec2:runinstances", "glue:createdevendpoint",
}


@rule("iam", order=10, scope="global", label="IAM", needs_org=True)
def audit_iam(session, org_account_ids, region):
    iam = session.client("iam", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    summary = safe_call(iam.get_account_summary)
    if not err(summary):
        mfa = summary.get("SummaryMap", {}).get("AccountMFAEnabled", 0)
        if mfa != 1:
            findings.append(Finding("Root Account Without MFA", "root", "CRITICAL",
                                     "AccountMFAEnabled=0", "Enable MFA on the root account immediately"))
    elif is_denied(summary):
        gaps.append(Finding("Account Summary Check Denied", "account", "INFO", summary["__error__"],
                             "Grant iam:GetAccountSummary to verify root MFA"))

    pw = safe_call(iam.get_account_password_policy)
    if err(pw):
        if is_true_not_found(pw, "get_login_profile") or pw.get("__code__") == "NoSuchEntity":
            findings.append(Finding("IAM Password Policy Not Set", "account", "HIGH",
                                     "No account password policy configured",
                                     "Configure an account password policy (PCI-DSS Req 8.3)"))
        elif is_denied(pw):
            gaps.append(Finding("Password Policy Check Denied", "account", "INFO", pw["__error__"],
                                 "Grant iam:GetAccountPasswordPolicy to verify this control"))
        else:
            findings.append(Finding("IAM Password Policy Not Set", "account", "HIGH",
                                     pw["__error__"], "Configure an account password policy (PCI-DSS Req 8.3)"))
    else:
        policy = pw.get("PasswordPolicy", {})
        min_len = policy.get("MinimumPasswordLength", 0)
        has_symbols = policy.get("RequireSymbols", False)
        has_history = policy.get("PasswordReusePrevention", 0)
        has_upper = policy.get("RequireUppercaseCharacters", False)
        has_lower = policy.get("RequireLowercaseCharacters", False)
        has_numbers = policy.get("RequireNumbers", False)
        max_age = policy.get("MaxPasswordAge")
        weak_reasons = []
        if min_len < 12:
            weak_reasons.append(f"MinLength={min_len} (<12)")
        if not has_symbols:
            weak_reasons.append("RequireSymbols=False")
        if not has_history:
            weak_reasons.append("PasswordReusePrevention not set")
        if not has_upper:
            weak_reasons.append("RequireUppercaseCharacters=False")
        if not has_lower:
            weak_reasons.append("RequireLowercaseCharacters=False")
        if not has_numbers:
            weak_reasons.append("RequireNumbers=False")
        if not max_age or max_age > 90:
            weak_reasons.append(f"MaxPasswordAge={max_age} (PCI-DSS 8.3.9 wants <=90 days)")
        if weak_reasons:
            findings.append(Finding(
                "Weak IAM Password Policy", "account", "HIGH",
                "; ".join(weak_reasons),
                "Require length>=12, all 4 character classes, reuse prevention, and MaxPasswordAge<=90"))

    users, roles, groups, policies = [], [], [], []
    u_items, u_e = _paginate_all(iam, "list_users", "Users")
    users = u_items
    if u_e is not None and not u_items:
        gaps.append(Finding("List Users Failed", "account", "INFO", str(u_e), "Check iam:ListUsers permission"))

    r_items, r_e = _paginate_all(iam, "list_roles", "Roles")
    roles = r_items
    if r_e is not None and not r_items:
        gaps.append(Finding("List Roles Failed", "account", "INFO", str(r_e), "Check iam:ListRoles permission"))

    g_items, g_e = _paginate_all(iam, "list_groups", "Groups")
    groups = g_items
    if g_e is not None and not g_items:
        gaps.append(Finding("List Groups Failed", "account", "INFO", str(g_e), "Check iam:ListGroups permission"))

    p_items, p_e = _paginate_all(iam, "list_policies", "Policies", Scope="Local")
    policies = p_items
    if p_e is not None and not p_items:
        gaps.append(Finding("List Customer-Managed Policies Failed", "account", "INFO", str(p_e),
                             "Check iam:ListPolicies permission"))

    scanned["IAM Users"] = [u["UserName"] for u in users]
    scanned["IAM Roles"] = [r["RoleName"] for r in roles]
    scanned["IAM Groups"] = [g["GroupName"] for g in groups]
    scanned["Customer-Managed Policies"] = [p["PolicyName"] for p in policies]

    no_mfa_users = []
    for user in users:
        uname = user["UserName"]

        has_console_password = False
        login_profile = safe_call(iam.get_login_profile, UserName=uname)
        if err(login_profile):
            if is_denied(login_profile):
                gaps.append(Finding("MFA Check Denied (Could Not Read Login Profile)", uname, "INFO",
                                     login_profile["__error__"],
                                     "Grant iam:GetLoginProfile to verify console/MFA status for this user"))
        else:
            has_console_password = True
            mfa_devices = safe_call(iam.list_mfa_devices, UserName=uname)
            if err(mfa_devices):
                if is_denied(mfa_devices):
                    gaps.append(Finding("MFA Device Check Denied", uname, "INFO", mfa_devices["__error__"],
                                         "Grant iam:ListMFADevices to verify this control"))
            else:
                if not mfa_devices.get("MFADevices"):
                    no_mfa_users.append(uname)

        pw_last_used = user.get("PasswordLastUsed")
        if has_console_password:
            if pw_last_used is None:
                findings.append(Finding(
                    "Inactive IAM Console User", uname, "MEDIUM",
                    "Console password is set but has never been used to sign in",
                    "Remove console access if not needed, or confirm the user completes first sign-in"))
            else:
                pw_stale_days = (now_utc() - pw_last_used).days
                if pw_stale_days > 90:
                    findings.append(Finding(
                        "Inactive IAM Console User", uname, "MEDIUM",
                        f"Last console sign-in {pw_stale_days}d ago",
                        "Disable console access for users who no longer need it"))

        create_date = user.get("CreateDate")
        last_activity = pw_last_used
        if create_date and (now_utc() - create_date).days > 90:
            if last_activity is None:
                findings.append(Finding(
                    "Unused IAM User", uname, "MEDIUM",
                    f"Created {(now_utc() - create_date).days}d ago with no console sign-in on record",
                    "Remove this user if it is not actually needed"))

        inline = safe_call(iam.list_user_policies, UserName=uname)
        if not err(inline):
            for pname in inline.get("PolicyNames", []):
                doc_resp = safe_call(iam.get_user_policy, UserName=uname, PolicyName=pname)
                if not err(doc_resp) and _has_wildcard_action(doc_resp.get("PolicyDocument", {})):
                    findings.append(Finding(
                        "Overprivileged Inline User Policies", f"{uname}/{pname}", "HIGH",
                        "Inline policy contains Action:* with no scoping condition",
                        "Replace with least-privilege managed policy"))
        elif is_denied(inline):
            gaps.append(Finding("Inline User Policy Check Denied", uname, "INFO", inline["__error__"],
                                 "Grant iam:ListUserPolicies to verify this control"))

        attached = safe_call(iam.list_attached_user_policies, UserName=uname)
        if not err(attached):
            for ap in attached.get("AttachedPolicies", []):
                if ap.get("PolicyName") in ADMIN_POLICY_NAMES:
                    findings.append(Finding(
                        "Users With Administrator/PowerUser Policy Attached", uname, "CRITICAL",
                        f"Attached managed policy: {ap.get('PolicyName')}",
                        "Replace broad managed policy with least-privilege custom policy"))
        elif is_denied(attached):
            gaps.append(Finding("Attached User Policy Check Denied", uname, "INFO", attached["__error__"],
                                 "Grant iam:ListAttachedUserPolicies to verify this control"))

    for uname in no_mfa_users:
        findings.append(Finding("Users Without MFA", uname, "CRITICAL",
                                 "Console access enabled, no active MFA device",
                                 "Enable MFA or disable console access for this user"))

    for pol in policies:
        ver = safe_call(iam.get_policy_version, PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"])
        if err(ver):
            if is_denied(ver):
                gaps.append(Finding("Policy Version Check Denied", pol["PolicyName"], "INFO", ver["__error__"],
                                     "Grant iam:GetPolicyVersion to verify this control"))
            continue
        doc = ver.get("PolicyVersion", {}).get("Document", {})
        if _has_wildcard_action(doc):
            findings.append(Finding(
                "Customer-Managed Policies With Action:* Wildcard", pol["PolicyName"], "CRITICAL",
                "Policy statement allows Action:* with no scoping condition",
                "Scope the policy to specific actions/resources"))
        found_actions = _collect_actions(doc) & DANGEROUS_COMBO_ACTIONS
        if len(found_actions) >= 2:
            findings.append(Finding(
                "Policies With Potential Privilege-Escalation Combo", pol["PolicyName"], "HIGH",
                f"Combines dangerous actions: {sorted(found_actions)}",
                "Manually validate escalation path; split/scope these permissions"))

    admin_groups = {}
    for g in groups:
        gname = g["GroupName"]

        attached = safe_call(iam.list_attached_group_policies, GroupName=gname)
        if not err(attached):
            for ap in attached.get("AttachedPolicies", []):
                if ap.get("PolicyName") in ADMIN_POLICY_NAMES:
                    admin_groups[gname] = ap.get("PolicyName")
                    findings.append(Finding(
                        "Groups With Administrator/PowerUser Policy Attached", gname, "CRITICAL",
                        f"Attached managed policy: {ap.get('PolicyName')}",
                        "Replace broad managed policy with least-privilege custom policy"))
        elif is_denied(attached):
            gaps.append(Finding("Attached Group Policy Check Denied", gname, "INFO", attached["__error__"],
                                 "Grant iam:ListAttachedGroupPolicies to verify this control"))

        inline = safe_call(iam.list_group_policies, GroupName=gname)
        if not err(inline):
            for pname in inline.get("PolicyNames", []):
                doc_resp = safe_call(iam.get_group_policy, GroupName=gname, PolicyName=pname)
                if not err(doc_resp) and _has_wildcard_action(doc_resp.get("PolicyDocument", {})):
                    findings.append(Finding(
                        "Overprivileged Inline Group Policies", f"{gname}/{pname}", "HIGH",
                        "Inline policy contains Action:* with no scoping condition",
                        "Replace with least-privilege managed policy"))
        elif is_denied(inline):
            gaps.append(Finding("Inline Group Policy Check Denied", gname, "INFO", inline["__error__"],
                                 "Grant iam:ListGroupPolicies to verify this control"))

    for gname, pol_name in admin_groups.items():
        members = safe_call(iam.get_group, GroupName=gname)
        if not err(members):
            for u in members.get("Users", []):
                findings.append(Finding(
                    "Users Inheriting Admin Access Via Group Membership",
                    f"{u['UserName']} (via group {gname})", "CRITICAL",
                    f"Group '{gname}' has {pol_name} attached and this user is a member",
                    "Review group membership; remove the user or de-privilege the group"))
        elif is_denied(members):
            gaps.append(Finding("Group Membership Check Denied", gname, "INFO", members["__error__"],
                                 "Grant iam:GetGroup to verify who inherits this group's access"))

    for role in roles:
        rname = role["RoleName"]
        trust = role.get("AssumeRolePolicyDocument", {})
        for stmt in _statements(trust):
            principal = stmt.get("Principal", {})
            aws_p = principal.get("AWS") if isinstance(principal, dict) else None
            arns = [aws_p] if isinstance(aws_p, str) else (aws_p or [])
            for arn in arns:
                if "arn:aws:iam::" in arn:
                    acct = arn.split("::")[1].split(":")[0]
                    if org_account_ids and acct not in org_account_ids:
                        findings.append(Finding(
                            "Roles With External Account Trust", rname, "HIGH",
                            f"Trust policy allows external account {acct} to assume this role",
                            "Verify the trusted account is legitimate and intended"))

        if "PermissionsBoundary" not in role:
            findings.append(Finding(
                "Roles Without Permission Boundary", rname, "MEDIUM",
                "No PermissionsBoundary attached",
                "Attach a permissions boundary to limit maximum privilege"))

        attached = safe_call(iam.list_attached_role_policies, RoleName=rname)
        if not err(attached):
            for ap in attached.get("AttachedPolicies", []):
                if ap.get("PolicyName") in ADMIN_POLICY_NAMES:
                    findings.append(Finding(
                        "Roles With Administrator/PowerUser Policy Attached", rname, "CRITICAL",
                        f"Attached managed policy: {ap.get('PolicyName')}",
                        "Replace broad managed policy with least-privilege custom policy"))
        elif is_denied(attached):
            gaps.append(Finding("Attached Role Policy Check Denied", rname, "INFO", attached["__error__"],
                                 "Grant iam:ListAttachedRolePolicies to verify this control"))

        inline = safe_call(iam.list_role_policies, RoleName=rname)
        if not err(inline):
            for pname in inline.get("PolicyNames", []):
                doc_resp = safe_call(iam.get_role_policy, RoleName=rname, PolicyName=pname)
                if not err(doc_resp) and _has_wildcard_action(doc_resp.get("PolicyDocument", {})):
                    findings.append(Finding(
                        "Overprivileged Inline Role Policies", f"{rname}/{pname}", "HIGH",
                        "Inline policy contains Action:* with no scoping condition",
                        "Replace with least-privilege managed policy"))
        elif is_denied(inline):
            gaps.append(Finding("Inline Role Policy Check Denied", rname, "INFO", inline["__error__"],
                                 "Grant iam:ListRolePolicies to verify this control"))

    if not users:
        findings.append(Finding("No IAM Users Found", "account", "INFO", "Zero IAM users", "-"))
    if not roles:
        findings.append(Finding("No IAM Roles Found", "account", "INFO", "Zero IAM roles", "-"))
    if not groups:
        findings.append(Finding("No IAM Groups Found", "account", "INFO", "Zero IAM groups", "-"))

    return findings, scanned, gaps
