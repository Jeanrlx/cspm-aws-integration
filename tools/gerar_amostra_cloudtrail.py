"""
Gera samples/cloudtrail_ataque_simulado.json: eventos do CloudTrail FICTÍCIOS,
no formato real dos registros (campo "Records"), para testar o detector sem
conta AWS. Conta 123456789012 e IPs de faixas de documentação (RFC 5737).

Cenário: força bruta no console -> login sem MFA -> reconhecimento com
AccessDenied -> persistência (usuário + admin + access key) -> SG aberto ->
CloudTrail parado -> root entra para responder. Há também eventos normais.
"""
import json
import uuid
from datetime import datetime, timedelta
from pathlib import Path

ACCOUNT = "123456789012"
ATTACKER_IP = "203.0.113.45"
ADMIN_IP = "198.51.100.7"
OFFICE_IP = "192.0.2.10"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
T0 = datetime(2026, 11, 14, 2, 10, 0)


def user(name):
    return {"type": "IAMUser", "principalId": f"AIDA{name.upper().replace('-', '')[:12]:X<16}",
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}", "accountId": ACCOUNT, "userName": name}


def root():
    return {"type": "Root", "principalId": ACCOUNT, "arn": f"arn:aws:iam::{ACCOUNT}:root",
            "accountId": ACCOUNT, "accessKeyId": ""}


def role(name):
    return {"type": "AssumedRole", "principalId": f"AROAEXAMPLE:{name}",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{name}/session", "accountId": ACCOUNT,
            "sessionContext": {"sessionIssuer": {"type": "Role", "userName": name,
                                                 "arn": f"arn:aws:iam::{ACCOUNT}:role/{name}"}}}


def ev(t, identity, source, name, ip, ua=UA, region="us-east-1", req=None, resp=None,
       error=None, extra=None, etype="AwsApiCall"):
    r = {
        "eventVersion": "1.09", "userIdentity": identity,
        "eventTime": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source, "eventName": name, "awsRegion": region,
        "sourceIPAddress": ip, "userAgent": ua,
        "requestParameters": req, "responseElements": resp,
        "eventID": str(uuid.uuid5(uuid.NAMESPACE_URL, f"{t}{name}{ip}")),
        "readOnly": name.startswith(("Describe", "List", "Get")),
        "eventType": etype, "managementEvent": True,
        "recipientAccountId": ACCOUNT, "eventCategory": "Management",
    }
    if error:
        r["errorCode"], r["errorMessage"] = error
    if extra:
        r["additionalEventData"] = extra
    return r


def login(t, identity, ip, ok, mfa):
    return ev(t, identity, "signin.amazonaws.com", "ConsoleLogin", ip,
              resp={"ConsoleLogin": "Success" if ok else "Failure"},
              error=None if ok else ("", "Failed authentication"),
              extra={"MobileVersion": "No", "MFAUsed": "Yes" if mfa else "No"},
              etype="AwsConsoleSignIn")


def build():
    R = []
    t = T0
    # Ruído normal antes do ataque
    R.append(ev(t - timedelta(minutes=40), role("ci-deploy"), "ec2.amazonaws.com", "DescribeInstances", "54.240.197.1", ua="aws-cli/2.15"))
    R.append(login(t - timedelta(minutes=30), user("ops-carla"), OFFICE_IP, True, True))
    R.append(ev(t - timedelta(minutes=29), user("ops-carla"), "s3.amazonaws.com", "ListBuckets", OFFICE_IP))

    # 1. Força bruta no console
    for i in range(12):
        R.append(login(t + timedelta(seconds=20 * i), user("dev-ana"), ATTACKER_IP, False, False))
    # 2. Login com sucesso, sem MFA
    t = T0 + timedelta(minutes=5)
    R.append(login(t, user("dev-ana"), ATTACKER_IP, True, False))
    # 3. Reconhecimento com AccessDenied
    recon = [("iam.amazonaws.com", "ListUsers", ("AccessDenied", "not authorized")),
             ("iam.amazonaws.com", "ListRoles", ("AccessDenied", "not authorized")),
             ("secretsmanager.amazonaws.com", "ListSecrets", ("AccessDenied", "not authorized")),
             ("ec2.amazonaws.com", "DescribeInstances", ("Client.UnauthorizedOperation", "not authorized")),
             ("rds.amazonaws.com", "DescribeDBInstances", ("AccessDenied", "not authorized")),
             ("kms.amazonaws.com", "ListKeys", ("AccessDenied", "not authorized")),
             ("s3.amazonaws.com", "ListBuckets", None),
             ("lambda.amazonaws.com", "ListFunctions20150331", ("AccessDenied", "not authorized"))]
    for i, (src, name, err) in enumerate(recon):
        R.append(ev(t + timedelta(minutes=2, seconds=10 * i), user("dev-ana"), src, name, ATTACKER_IP, error=err))
    # 4. Persistência
    t = T0 + timedelta(minutes=10)
    R.append(ev(t, user("dev-ana"), "iam.amazonaws.com", "CreateUser", ATTACKER_IP,
                req={"userName": "backup-svc"}, resp={"user": {"userName": "backup-svc"}}))
    R.append(ev(t + timedelta(seconds=40), user("dev-ana"), "iam.amazonaws.com", "AttachUserPolicy", ATTACKER_IP,
                req={"userName": "backup-svc", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))
    R.append(ev(t + timedelta(seconds=75), user("dev-ana"), "iam.amazonaws.com", "CreateAccessKey", ATTACKER_IP,
                req={"userName": "backup-svc"},
                resp={"accessKey": {"userName": "backup-svc", "accessKeyId": "AKIAEXAMPLEBACKUP01", "status": "Active"}}))
    # 5. Security group aberto
    t = T0 + timedelta(minutes=14)
    R.append(ev(t, user("backup-svc"), "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", ATTACKER_IP, ua="aws-cli/2.15",
                req={"groupId": "sg-0abc123", "ipPermissions": {"items": [
                    {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
                     "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}))
    # 6. CloudTrail parado
    t = T0 + timedelta(minutes=16)
    R.append(ev(t, user("backup-svc"), "cloudtrail.amazonaws.com", "StopLogging", ATTACKER_IP, ua="aws-cli/2.15",
                req={"name": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/management-events"}))
    # Ruído normal
    R.append(ev(T0 + timedelta(hours=1), role("ci-deploy"), "ec2.amazonaws.com", "DescribeInstances", "54.240.197.1", ua="aws-cli/2.15"))
    # 7. Root entra para responder
    t = T0 + timedelta(hours=6, minutes=20)
    R.append(login(t, root(), ADMIN_IP, True, False))
    R.append(ev(t + timedelta(minutes=3), root(), "cloudtrail.amazonaws.com", "StartLogging", ADMIN_IP,
                req={"name": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/management-events"}))
    R.sort(key=lambda r: r["eventTime"])
    return {"Records": R}


if __name__ == "__main__":
    out = Path(__file__).resolve().parent.parent / "samples" / "cloudtrail_ataque_simulado.json"
    out.write_text(json.dumps(build(), indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"✅ {out}")
