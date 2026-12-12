"""Shared primitives for the AWS audit rules.

Contains the ``Finding`` record, resilient boto3 call wrappers, shared
constants/error-code sets, and the rule registry used by the entrypoint to
auto-discover and execute every rule module in this package.
"""

import datetime

from botocore.exceptions import ClientError, EndpointConnectionError


# ---------------------------------------------------------------------------
# Shared rule data
# ---------------------------------------------------------------------------
ACCESS_DENIED_CODES = {
    "AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
    "UnauthorizedAccess", "AuthorizationError",
}
NOT_FOUND_CODES = {
    "get_bucket_encryption": {"ServerSideEncryptionConfigurationNotFoundError"},
    "get_public_access_block": {"NoSuchPublicAccessBlockConfiguration"},
    "get_bucket_policy": {"NoSuchBucketPolicy"},
    "get_bucket_replication": {"ReplicationConfigurationNotFoundError"},
    "get_login_profile": {"NoSuchEntity"},
}

ADMIN_POLICY_NAMES = {"AdministratorAccess", "PowerUserAccess"}


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


class Finding:
    __slots__ = ("check", "resource", "severity", "detail", "ref")

    def __init__(self, check, resource, severity, detail, ref):
        self.check = check
        self.resource = resource
        self.severity = severity.upper()
        self.detail = detail
        self.ref = ref


def safe_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "Unknown")
        msg = e.response.get("Error", {}).get("Message", "")
        return {"__error__": f"{code}: {msg}", "__code__": code}
    except EndpointConnectionError as e:
        return {"__error__": str(e), "__code__": "EndpointConnectionError"}
    except Exception as e:
        return {"__error__": f"{type(e).__name__}: {e}", "__code__": type(e).__name__}


def err(resp):
    return isinstance(resp, dict) and "__error__" in resp


def is_denied(resp):
    return err(resp) and resp.get("__code__") in ACCESS_DENIED_CODES


def is_true_not_found(resp, call_name):
    return err(resp) and resp.get("__code__") in NOT_FOUND_CODES.get(call_name, set())


def _statements(doc):
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    return [s for s in stmts if isinstance(s, dict)]


def _has_wildcard_action(doc):
    for stmt in _statements(doc):
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        if "*" in actions and not stmt.get("Condition"):
            return True
    return False


def _collect_actions(doc):
    out = set()
    for stmt in _statements(doc):
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        out.update(a.lower() for a in actions)
    return out


def _paginate_all(client, operation_name, result_key, **kwargs):
    items = []
    try:
        paginator = client.get_paginator(operation_name)
        for page in paginator.paginate(**kwargs):
            items.extend(page.get(result_key, []))
        return items, None
    except ClientError as e:
        return items, e
    except Exception as e:
        return items, e


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

class Rule:
    """A discoverable audit rule and the metadata needed to invoke it."""

    __slots__ = ("name", "label", "func", "scope", "order", "needs_org", "needs_lookback")

    def __init__(self, name, label, func, scope, order, needs_org=False, needs_lookback=False):
        self.name = name
        self.label = label
        self.func = func
        self.scope = scope
        self.order = order
        self.needs_org = needs_org
        self.needs_lookback = needs_lookback

    def run(self, session, org_account_ids, region, lookback):
        if self.scope == "global":
            if self.needs_lookback:
                return self.func(session, org_account_ids, lookback, region)
            if self.needs_org:
                return self.func(session, org_account_ids, region)
            return self.func(session, region)
        if self.needs_org:
            return self.func(session, org_account_ids, region)
        return self.func(session, region)


_RULES = []


def rule(name, order, scope="region", label=None, needs_org=False, needs_lookback=False):
    """Register an audit function as a discoverable rule.

    ``scope`` is ``"global"`` (runs once) or ``"region"`` (runs per region).
    ``needs_org`` / ``needs_lookback`` control which arguments are forwarded.
    """

    def decorator(func):
        _RULES.append(Rule(name, label or func.__name__, func, scope, order,
                           needs_org, needs_lookback))
        return func

    return decorator


def get_rules():
    """Return every registered rule, ordered deterministically."""
    return sorted(_RULES, key=lambda r: r.order)
