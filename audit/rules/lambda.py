import json
from botocore.exceptions import ClientError
from rules.base import (
    Finding, safe_call, err, is_denied, is_true_not_found, now_utc,
    _paginate_all, _statements, _has_wildcard_action, _collect_actions,
    ACCESS_DENIED_CODES, NOT_FOUND_CODES, ADMIN_POLICY_NAMES, rule,
)


# ---------------------------------------------------------------------------
# LAMBDA DOMAIN
# ---------------------------------------------------------------------------

@rule("lambda", order=100, scope="region", needs_org=True)
def audit_lambda(session, org_account_ids, region):
    lam = session.client("lambda", region_name=region)
    iam = session.client("iam", region_name=region)
    findings = []
    gaps = []
    scanned = {}

    functions, f_err = _paginate_all(lam, "list_functions", "Functions")
    scanned["Lambda Functions"] = [f.get("FunctionName") for f in functions]
    if f_err is not None and not functions:
        (gaps if isinstance(f_err, ClientError) and
         f_err.response.get("Error", {}).get("Code") in ACCESS_DENIED_CODES else findings).append(Finding(
            "List Functions Failed", region, "INFO", str(f_err),
            "Check lambda:ListFunctions permission"))

    role_admin_cache = {}

    def role_has_admin(role_arn):
        if role_arn in role_admin_cache:
            return role_admin_cache[role_arn]
        role_name = role_arn.split("/")[-1]
        attached = safe_call(iam.list_attached_role_policies, RoleName=role_name)
        result = False
        if not err(attached):
            result = any(ap.get("PolicyName") in ADMIN_POLICY_NAMES for ap in attached.get("AttachedPolicies", []))
        role_admin_cache[role_arn] = result
        return result

    role_usage = {}
    for fn in functions:
        fname = fn.get("FunctionName")
        runtime = fn.get("Runtime", "")
        role_arn = fn.get("Role", "")
        role_usage.setdefault(role_arn, []).append(fname)

        if runtime and (runtime.startswith("python2") or runtime.startswith("nodejs1")
                        or runtime.startswith("nodejs8") or runtime.startswith("nodejs10")
                        or runtime.startswith("nodejs12") or "dotnetcore" in runtime
                        or runtime.startswith("ruby2.5") or runtime.startswith("go1")):
            findings.append(Finding(
                "Lambda Using Supported Runtime Environment", fname, "HIGH",
                f"Runtime={runtime} is deprecated/unsupported by AWS",
                "Migrate to a currently-supported runtime version"))

        if role_arn and role_has_admin(role_arn):
            findings.append(Finding(
                "Lambda Function With Admin Privileges", fname, "CRITICAL",
                f"Execution role {role_arn} has AdministratorAccess/PowerUserAccess attached",
                "Scope the execution role to only the permissions this function needs"))

        url_cfg = safe_call(lam.get_function_url_config, FunctionName=fname)
        if not err(url_cfg):
            if url_cfg.get("AuthType") == "NONE":
                findings.append(Finding(
                    "Check Lambda Function URL Not in Use", fname, "HIGH",
                    "Function URL configured with AuthType=NONE (publicly invocable, unauthenticated)",
                    "Set AuthType=AWS_IAM or remove the function URL if not needed"))
        elif is_denied(url_cfg):
            gaps.append(Finding("Function URL Check Denied", fname, "INFO", url_cfg["__error__"],
                                 "Grant lambda:GetFunctionUrlConfig"))

        policy_resp = safe_call(lam.get_policy, FunctionName=fname)
        if not err(policy_resp):
            try:
                pdoc = json.loads(policy_resp.get("Policy", "{}"))
            except json.JSONDecodeError:
                pdoc = {}
            for stmt in pdoc.get("Statement", []):
                principal = stmt.get("Principal")
                if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                    findings.append(Finding(
                        "Function Exposed", fname, "HIGH",
                        "Resource policy allows Principal: * to invoke this function",
                        "Restrict the resource policy to specific accounts/services"))
                aws_p = principal.get("AWS") if isinstance(principal, dict) else None
                arns = [aws_p] if isinstance(aws_p, str) else (aws_p or [])
                for parn in arns:
                    if parn != "*" and "arn:aws:iam::" in parn:
                        acct = parn.split("::")[1].split(":")[0]
                        if org_account_ids and acct not in org_account_ids:
                            findings.append(Finding(
                                "Lambda Cross Account Access", fname, "HIGH",
                                f"Resource policy grants invoke access to non-org account {acct}",
                                "Verify intent; restrict the resource policy to org accounts only"))
        elif is_denied(policy_resp):
            gaps.append(Finding("Function Policy Check Denied", fname, "INFO", policy_resp["__error__"],
                                 "Grant lambda:GetPolicy"))

    for role_arn, fnames in role_usage.items():
        if len(fnames) > 1 and role_has_admin(role_arn):
            findings.append(Finding(
                "Lambda Functions Should not Share Roles that Contain Admin Privileges",
                role_arn, "HIGH",
                f"Shared by {len(fnames)} functions: {', '.join(fnames)}",
                "Give each function its own least-privilege role instead of sharing an admin-capable one"))

    if not functions:
        findings.append(Finding("No Lambda Functions Found", region, "INFO", "Zero Lambda functions in this region", "-"))

    return findings, scanned, gaps
