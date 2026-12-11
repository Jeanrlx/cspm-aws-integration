"""Coleta de S3 (global; cada bucket é lido na própria região)."""

from __future__ import annotations

import json

from ._util import is_error, safe

NOT_CONFIGURED = ("NoSuchPublicAccessBlockConfiguration", "NoSuchBucketPolicy",
                  "ServerSideEncryptionConfigurationNotFoundError")


def collect(session, region=None, account_id: str | None = None) -> dict:
    s3 = session.client("s3")
    data = {"account_public_access_block": None, "buckets": []}

    if account_id:
        pab = safe(session.client("s3control").get_public_access_block,
                   none_on=NOT_CONFIGURED, AccountId=account_id)
        data["account_public_access_block"] = (
            pab if pab is None or is_error(pab) else pab["PublicAccessBlockConfiguration"])

    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        loc = safe(s3.get_bucket_location, Bucket=name)
        bregion = "us-east-1" if not loc or is_error(loc) else (loc.get("LocationConstraint") or "us-east-1")
        c = session.client("s3", bregion)

        pab = safe(c.get_public_access_block, none_on=NOT_CONFIGURED, Bucket=name)
        pol = safe(c.get_bucket_policy, none_on=NOT_CONFIGURED, Bucket=name)
        acl = safe(c.get_bucket_acl, Bucket=name)
        ver = safe(c.get_bucket_versioning, Bucket=name)
        log = safe(c.get_bucket_logging, Bucket=name)
        enc = safe(c.get_bucket_encryption, none_on=NOT_CONFIGURED, Bucket=name)

        data["buckets"].append({
            "name": name,
            "region": bregion,
            "public_access_block": pab if pab is None or is_error(pab) else pab["PublicAccessBlockConfiguration"],
            "policy": pol if pol is None or is_error(pol) else json.loads(pol["Policy"]),
            "acl_grants": acl if is_error(acl) else acl.get("Grants", []),
            "versioning": ver if is_error(ver) else ver.get("Status", "Disabled"),
            "logging": log if is_error(log) else ("LoggingEnabled" in log),
            "encryption": enc if enc is None or is_error(enc) else
            [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
             for r in enc["ServerSideEncryptionConfiguration"]["Rules"]
             if "ApplyServerSideEncryptionByDefault" in r],
        })
    return data
