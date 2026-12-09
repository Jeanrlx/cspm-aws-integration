"""
aws_collector.py
Coleta dados reais da AWS via boto3 para alimentar o agente CSPM no CrewAI.
Substitui os arquivos JSON estáticos por dados ao vivo.
"""

import boto3
import json
from datetime import datetime, timezone
from botocore.exceptions import ClientError, NoCredentialsError


def get_session(profile_name=None, region="us-east-1"):
    """Cria sessão AWS. Usa variáveis de ambiente ou AWS CLI profile."""
    if profile_name:
        return boto3.Session(profile_name=profile_name, region_name=region)
    return boto3.Session(region_name=region)


def _paginate(client, method, key):
    """Junta todas as páginas de uma chamada List/Describe."""
    items = []
    for page in client.get_paginator(method).paginate():
        items.extend(page.get(key, []))
    return items


# ─────────────────────────────────────────────
# IAM
# ─────────────────────────────────────────────

def collect_iam(session):
    iam = session.client("iam")
    data = {}

    # Usuários IAM
    users = _paginate(iam, "list_users", "Users")
    enriched_users = []
    for user in users:
        user_data = {
            "UserName": user["UserName"],
            "UserId": user["UserId"],
            "Arn": user["Arn"],
            "CreateDate": user["CreateDate"].isoformat(),
            "PasswordLastUsed": user.get("PasswordLastUsed", "Never"),
            "MFAEnabled": False,
            "AccessKeys": [],
            "InlinePolicies": [],
            "AttachedPolicies": [],
        }

        # MFA
        mfa = iam.list_mfa_devices(UserName=user["UserName"])["MFADevices"]
        user_data["MFAEnabled"] = len(mfa) > 0

        # Access Keys
        keys = iam.list_access_keys(UserName=user["UserName"])["AccessKeyMetadata"]
        for key in keys:
            user_data["AccessKeys"].append({
                "AccessKeyId": key["AccessKeyId"],
                "Status": key["Status"],
                "CreateDate": key["CreateDate"].isoformat(),
            })

        # Políticas inline
        inline = iam.list_user_policies(UserName=user["UserName"])["PolicyNames"]
        user_data["InlinePolicies"] = inline
        user_data["InlinePolicyDocuments"] = {
            name: iam.get_user_policy(UserName=user["UserName"], PolicyName=name)["PolicyDocument"]
            for name in inline
        }

        # Políticas gerenciadas
        attached = iam.list_attached_user_policies(UserName=user["UserName"])["AttachedPolicies"]
        user_data["AttachedPolicies"] = [p["PolicyName"] for p in attached]

        enriched_users.append(user_data)

    data["Users"] = enriched_users

    # Roles IAM
    roles = _paginate(iam, "list_roles", "Roles")
    data["Roles"] = [
        {
            "RoleName": r["RoleName"],
            "Arn": r["Arn"],
            "CreateDate": r["CreateDate"].isoformat(),
            "AssumeRolePolicyDocument": r.get("AssumeRolePolicyDocument", {}),
        }
        for r in roles
    ]

    # Políticas gerenciadas pelo cliente (documento da versão padrão)
    data["CustomerPolicies"] = []
    for pol in iam.get_paginator("list_policies").paginate(Scope="Local"):
        for p in pol["Policies"]:
            doc = iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])["PolicyVersion"]["Document"]
            data["CustomerPolicies"].append({
                "PolicyName": p["PolicyName"],
                "Arn": p["Arn"],
                "AttachmentCount": p.get("AttachmentCount", 0),
                "Document": doc,
            })

    # Credential report: root, idade das chaves e credenciais sem uso
    data["CredentialReport"] = collect_credential_report(iam)

    # Password Policy
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
        data["PasswordPolicy"] = policy
    except ClientError:
        data["PasswordPolicy"] = "Not configured"

    return data


def collect_credential_report(iam, wait=2, tries=10):
    """Gera e lê o credential report (CSV com root e todos os usuários)."""
    import csv
    import io
    import time
    for _ in range(tries):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            break
        time.sleep(wait)
    content = iam.get_credential_report()["Content"].decode("utf-8")
    return list(csv.DictReader(io.StringIO(content)))


# ─────────────────────────────────────────────
# EC2 / Security Groups / VPC
# ─────────────────────────────────────────────

def collect_ec2(session):
    ec2 = session.client("ec2")
    data = {}

    # Security Groups
    sgs = _paginate(ec2, "describe_security_groups", "SecurityGroups")
    data["SecurityGroups"] = [
        {
            "GroupId": sg["GroupId"],
            "GroupName": sg["GroupName"],
            "VpcId": sg.get("VpcId", ""),
            "Description": sg["Description"],
            "InboundRules": sg["IpPermissions"],
            "OutboundRules": sg["IpPermissionsEgress"],
        }
        for sg in sgs
    ]

    # Instâncias EC2
    reservations = _paginate(ec2, "describe_instances", "Reservations")
    instances = []
    for r in reservations:
        for i in r["Instances"]:
            instances.append({
                "InstanceId": i["InstanceId"],
                "InstanceType": i["InstanceType"],
                "State": i["State"]["Name"],
                "PublicIpAddress": i.get("PublicIpAddress"),
                "PrivateIpAddress": i.get("PrivateIpAddress"),
                "SecurityGroups": [sg["GroupId"] for sg in i.get("SecurityGroups", [])],
                "IamInstanceProfile": i.get("IamInstanceProfile", {}).get("Arn"),
                "Tags": {t["Key"]: t["Value"] for t in i.get("Tags", [])},
                "LaunchTime": i["LaunchTime"].isoformat(),
                "MetadataOptions": i.get("MetadataOptions", {}),  # IMDSv2 check
            })
    data["Instances"] = instances

    # VPCs
    vpcs = _paginate(ec2, "describe_vpcs", "Vpcs")
    data["VPCs"] = [
        {
            "VpcId": v["VpcId"],
            "CidrBlock": v["CidrBlock"],
            "IsDefault": v["IsDefault"],
            "State": v["State"],
        }
        for v in vpcs
    ]

    return data


# ─────────────────────────────────────────────
# S3
# ─────────────────────────────────────────────

def collect_s3(session):
    s3 = session.client("s3")
    data = {"Buckets": []}

    buckets = s3.list_buckets()["Buckets"]
    for bucket in buckets:
        name = bucket["Name"]
        bucket_data = {
            "Name": name,
            "CreationDate": bucket["CreationDate"].isoformat(),
            "PublicAccessBlock": None,
            "Versioning": None,
            "Encryption": None,
            "ACL": None,
            "Logging": None,
        }

        # Public Access Block
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            bucket_data["PublicAccessBlock"] = pab
        except ClientError:
            bucket_data["PublicAccessBlock"] = "Not configured"

        # Versionamento
        try:
            v = s3.get_bucket_versioning(Bucket=name)
            bucket_data["Versioning"] = v.get("Status", "Disabled")
        except ClientError:
            bucket_data["Versioning"] = "Error"

        # Encriptação
        try:
            enc = s3.get_bucket_encryption(Bucket=name)
            rules = enc["ServerSideEncryptionConfiguration"]["Rules"]
            bucket_data["Encryption"] = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
        except ClientError:
            bucket_data["Encryption"] = "None"

        # Logging
        try:
            log = s3.get_bucket_logging(Bucket=name)
            bucket_data["Logging"] = "Enabled" if "LoggingEnabled" in log else "Disabled"
        except ClientError:
            bucket_data["Logging"] = "Error"

        data["Buckets"].append(bucket_data)

    return data


# ─────────────────────────────────────────────
# CloudTrail
# ─────────────────────────────────────────────

def collect_cloudtrail(session):
    ct = session.client("cloudtrail")
    trails = ct.describe_trails()["trailList"]
    enriched = []
    for trail in trails:
        t = {
            "Name": trail["Name"],
            "S3BucketName": trail.get("S3BucketName"),
            "IsMultiRegionTrail": trail.get("IsMultiRegionTrail", False),
            "LogFileValidationEnabled": trail.get("LogFileValidationEnabled", False),
            "CloudWatchLogsLogGroupArn": trail.get("CloudWatchLogsLogGroupArn"),
            "Status": None,
        }
        try:
            status = ct.get_trail_status(Name=trail["TrailARN"])
            t["Status"] = {
                "IsLogging": status.get("IsLogging"),
                "LatestDeliveryTime": str(status.get("LatestDeliveryTime")),
            }
        except ClientError:
            pass
        enriched.append(t)
    return {"Trails": enriched}


# ─────────────────────────────────────────────
# RDS
# ─────────────────────────────────────────────

def collect_rds(session):
    rds = session.client("rds")
    instances = _paginate(rds, "describe_db_instances", "DBInstances")
    return {
        "DBInstances": [
            {
                "DBInstanceIdentifier": db["DBInstanceIdentifier"],
                "DBInstanceClass": db["DBInstanceClass"],
                "Engine": db["Engine"],
                "EngineVersion": db["EngineVersion"],
                "PubliclyAccessible": db["PubliclyAccessible"],
                "StorageEncrypted": db["StorageEncrypted"],
                "MultiAZ": db["MultiAZ"],
                "BackupRetentionPeriod": db["BackupRetentionPeriod"],
                "DBInstanceStatus": db["DBInstanceStatus"],
                "VpcSecurityGroups": [sg["VpcSecurityGroupId"] for sg in db.get("VpcSecurityGroups", [])],
            }
            for db in instances
        ]
    }


# ─────────────────────────────────────────────
# Coletor principal
# ─────────────────────────────────────────────

def collect_all(profile_name=None, region="us-east-1"):
    """
    Coleta todos os dados da AWS e retorna um dicionário
    com a mesma estrutura esperada pelo agente CrewAI.
    """
    print(f"[{datetime.now().isoformat()}] Iniciando coleta AWS (região: {region})...")
    session = get_session(profile_name=profile_name, region=region)

    payload = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "region": region,
    }

    collectors = {
        "IAM": collect_iam,
        "EC2": collect_ec2,
        "S3": collect_s3,
        "CloudTrail": collect_cloudtrail,
        "RDS": collect_rds,
    }

    for service, fn in collectors.items():
        try:
            print(f"  Coletando {service}...")
            payload[service] = fn(session)
            print(f"  ✅ {service} OK")
        except NoCredentialsError:
            print(f"  ❌ Credenciais AWS não encontradas. Configure via 'aws configure' ou variáveis de ambiente.")
            raise
        except Exception as e:
            print(f"  ⚠️  {service} erro: {e}")
            payload[service] = {"error": str(e)}

    return payload


if __name__ == "__main__":
    data = collect_all()
    with open("aws_snapshot.json", "w") as f:
        json.dump(data, f, indent=2, default=str)
    print("\n✅ Snapshot salvo em aws_snapshot.json")
