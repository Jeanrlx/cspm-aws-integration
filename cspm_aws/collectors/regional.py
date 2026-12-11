"""Coletas regionais: EC2/VPC, CloudTrail, RDS, KMS, AWS Config, Access Analyzer, GuardDuty."""

from __future__ import annotations

from botocore.exceptions import ClientError

from ._util import is_error, paginate, safe


def ec2(session, region: str) -> dict:
    c = session.client("ec2", region)
    instances = []
    for r in paginate(c, "describe_instances", "Reservations"):
        for i in r["Instances"]:
            if i["State"]["Name"] == "terminated":
                continue
            instances.append({
                "id": i["InstanceId"],
                "state": i["State"]["Name"],
                "public_ip": i.get("PublicIpAddress"),
                "http_tokens": i.get("MetadataOptions", {}).get("HttpTokens"),
                "http_endpoint": i.get("MetadataOptions", {}).get("HttpEndpoint", "enabled"),
                "name": next((t["Value"] for t in i.get("Tags", []) if t["Key"] == "Name"), None),
            })
    flow = paginate(c, "describe_flow_logs", "FlowLogs")
    return {
        "security_groups": [{
            "id": g["GroupId"], "name": g["GroupName"], "vpc_id": g.get("VpcId"),
            "ingress": g.get("IpPermissions", []), "egress": g.get("IpPermissionsEgress", []),
        } for g in paginate(c, "describe_security_groups", "SecurityGroups")],
        "instances": instances,
        "vpcs": [{"id": v["VpcId"], "default": v.get("IsDefault", False)}
                 for v in paginate(c, "describe_vpcs", "Vpcs")],
        "flow_logs_vpcs": sorted({f["ResourceId"] for f in flow if f.get("FlowLogStatus", "ACTIVE") == "ACTIVE"}),
        "network_acls": [{"id": n["NetworkAclId"], "vpc_id": n.get("VpcId"), "entries": n.get("Entries", [])}
                         for n in paginate(c, "describe_network_acls", "NetworkAcls")],
        "ebs_default_encryption": c.get_ebs_encryption_by_default().get("EbsEncryptionByDefault", False),
    }


def cloudtrail(session, region: str) -> dict:
    c = session.client("cloudtrail", region)
    trails = []
    for t in c.describe_trails(includeShadowTrails=False).get("trailList", []):
        arn = t["TrailARN"]
        status = safe(c.get_trail_status, Name=arn)
        sel = safe(c.get_event_selectors, TrailName=arn)
        trails.append({
            "name": t["Name"],
            "arn": arn,
            "home_region": t.get("HomeRegion", region),
            "multi_region": t.get("IsMultiRegionTrail", False),
            "log_validation": t.get("LogFileValidationEnabled", False),
            "kms_key_id": t.get("KmsKeyId"),
            "s3_bucket": t.get("S3BucketName"),
            "is_logging": status if is_error(status) else status.get("IsLogging", False),
            "event_selectors": sel if is_error(sel) else {
                "basic": sel.get("EventSelectors", []),
                "advanced": sel.get("AdvancedEventSelectors", []),
            },
        })
    return {"trails": trails}


def rds(session, region: str) -> dict:
    c = session.client("rds", region)
    return {"instances": [{
        "id": d["DBInstanceIdentifier"],
        "engine": d.get("Engine"),
        "public": d.get("PubliclyAccessible", False),
        "encrypted": d.get("StorageEncrypted", False),
        "multi_az": d.get("MultiAZ", False),
        "backup_retention": d.get("BackupRetentionPeriod", 0),
        "auto_minor_upgrade": d.get("AutoMinorVersionUpgrade", False),
    } for d in paginate(c, "describe_db_instances", "DBInstances")]}


def kms(session, region: str) -> dict:
    c = session.client("kms", region)
    keys = []
    for k in paginate(c, "list_keys", "Keys"):
        meta = c.describe_key(KeyId=k["KeyId"])["KeyMetadata"]
        if meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") != "Enabled":
            continue
        if meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT" or meta.get("Origin") != "AWS_KMS":
            continue   # rotação automática só vale para chaves simétricas com material da AWS
        rot = safe(c.get_key_rotation_status, KeyId=k["KeyId"])
        keys.append({"id": k["KeyId"], "arn": meta["Arn"],
                     "rotation": rot if is_error(rot) else rot.get("KeyRotationEnabled", False)})
    return {"customer_keys": keys}


def config(session, region: str) -> dict:
    c = session.client("config", region)
    recorders = c.describe_configuration_recorders().get("ConfigurationRecorders", [])
    status = {s["name"]: s.get("recording", False)
              for s in c.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", [])}
    return {"recorders": [{
        "name": r["name"],
        "recording": status.get(r["name"], False),
        "all_supported": r.get("recordingGroup", {}).get("allSupported", False),
    } for r in recorders]}


def accessanalyzer(session, region: str) -> dict:
    c = session.client("accessanalyzer", region)
    analyzers = paginate(c, "list_analyzers", "analyzers")
    return {"analyzers": [{"name": a["name"], "type": a["type"], "status": a.get("status")}
                          for a in analyzers]}


def guardduty(session, region: str) -> dict:
    c = session.client("guardduty", region)
    out = []
    try:
        ids = paginate(c, "list_detectors", "DetectorIds")
    except ClientError as e:
        # Conta que nunca ativou o GuardDuty responde SubscriptionRequiredException:
        # é "desativado", não falha de coleta.
        if e.response.get("Error", {}).get("Code") == "SubscriptionRequiredException":
            return {"detectors": [], "subscription_required": True}
        raise
    for d in ids:
        out.append({"id": d, "status": c.get_detector(DetectorId=d).get("Status")})
    return {"detectors": out}


REGIONAL = {
    "ec2": ec2,
    "cloudtrail": cloudtrail,
    "rds": rds,
    "kms": kms,
    "config": config,
    "accessanalyzer": accessanalyzer,
    "guardduty": guardduty,
}
