"""Leitura de documentos de política IAM e de recursos."""

from __future__ import annotations


def as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def statements(doc):
    return as_list((doc or {}).get("Statement", []))


def grants_full_admin(doc) -> bool:
    """Allow com Action '*' (ou '*:*') em Resource '*'."""
    for st in statements(doc):
        if st.get("Effect") != "Allow" or "NotAction" in st:
            continue
        actions = as_list(st.get("Action"))
        if any(a in ("*", "*:*") for a in actions) and "*" in as_list(st.get("Resource")):
            return True
    return False


def principals_aws(st) -> list:
    pr = st.get("Principal")
    if pr == "*":
        return ["*"]
    if isinstance(pr, dict):
        return as_list(pr.get("AWS"))
    return []


def condition_keys(st) -> set:
    keys = set()
    for op, body in (st.get("Condition") or {}).items():
        if isinstance(body, dict):
            keys |= {k.lower() for k in body}
    return keys


def account_of(principal: str):
    if principal.isdigit():
        return principal
    parts = principal.split(":")
    return parts[4] if principal.startswith("arn:") and len(parts) > 4 else None


def is_public_allow(st) -> bool:
    """Allow para qualquer principal sem Condition."""
    return st.get("Effect") == "Allow" and "*" in principals_aws(st) and not st.get("Condition")
