"""Coleta de IAM (global)."""

from __future__ import annotations

import csv
import io
import time

from ._util import paginate, policy_doc, safe

AWS_POLICY = "arn:aws:iam::aws:policy/"


def _credential_report(iam, wait=2, tries=15) -> list:
    for _ in range(tries):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            break
        time.sleep(wait)
    content = iam.get_credential_report()["Content"]
    if isinstance(content, bytes):
        content = content.decode("utf-8")
    return list(csv.DictReader(io.StringIO(content)))


def _entities(iam, policy_name: str) -> dict:
    arn = AWS_POLICY + policy_name
    out = {"users": [], "groups": [], "roles": []}
    try:
        for page in iam.get_paginator("list_entities_for_policy").paginate(PolicyArn=arn):
            out["users"] += [u["UserName"] for u in page.get("PolicyUsers", [])]
            out["groups"] += [g["GroupName"] for g in page.get("PolicyGroups", [])]
            out["roles"] += [r["RoleName"] for r in page.get("PolicyRoles", [])]
    except Exception:   # política gerenciada inexistente no ambiente (ex.: simulador)
        pass
    return out


def collect(session, region=None) -> dict:
    iam = session.client("iam")
    data = {"summary": iam.get_account_summary()["SummaryMap"]}

    users = []
    for u in paginate(iam, "list_users", "Users"):
        name = u["UserName"]
        inline = paginate(iam, "list_user_policies", "PolicyNames", UserName=name)
        users.append({
            "name": name,
            "arn": u["Arn"],
            "created": u["CreateDate"],
            "groups": [g["GroupName"] for g in paginate(iam, "list_groups_for_user", "Groups", UserName=name)],
            "attached_policies": [p["PolicyArn"] for p in
                                  paginate(iam, "list_attached_user_policies", "AttachedPolicies", UserName=name)],
            "inline_policies": {n: policy_doc(iam.get_user_policy(UserName=name, PolicyName=n)["PolicyDocument"])
                                for n in inline},
            "access_keys": [{"id": k["AccessKeyId"], "status": k["Status"], "created": k["CreateDate"]}
                            for k in paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=name)],
            "mfa_devices": len(paginate(iam, "list_mfa_devices", "MFADevices", UserName=name)),
        })
    data["users"] = users

    data["groups"] = [{
        "name": g["GroupName"],
        "attached_policies": [p["PolicyArn"] for p in
                              paginate(iam, "list_attached_group_policies", "AttachedPolicies", GroupName=g["GroupName"])],
    } for g in paginate(iam, "list_groups", "Groups")]

    data["roles"] = [{
        "name": r["RoleName"],
        "arn": r["Arn"],
        "path": r.get("Path", "/"),
        "trust_policy": policy_doc(r.get("AssumeRolePolicyDocument", {})),
    } for r in paginate(iam, "list_roles", "Roles")]

    policies = []
    for p in paginate(iam, "list_policies", "Policies", Scope="Local"):
        version = iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])
        policies.append({
            "name": p["PolicyName"],
            "arn": p["Arn"],
            "attachments": p.get("AttachmentCount", 0),
            "document": policy_doc(version["PolicyVersion"]["Document"]),
        })
    data["customer_policies"] = policies

    pp = safe(iam.get_account_password_policy, none_on=("NoSuchEntity",))
    data["password_policy"] = pp["PasswordPolicy"] if pp and "PasswordPolicy" in pp else pp

    data["credential_report"] = _credential_report(iam)
    data["cloudshell_full_access"] = _entities(iam, "AWSCloudShellFullAccess")
    data["support_access"] = _entities(iam, "AWSSupportAccess")
    return data
