"""
main.py
Ponto de entrada principal da integração AWS → CrewAI CSPM.

Uso:
    python main.py                        # coleta real da AWS
    python main.py --mock                 # usa dados de exemplo (sem credenciais)
    python main.py --file snapshot.json   # usa snapshot salvo anteriormente
    python main.py --collect-only         # só coleta, não envia ao CrewAI
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# Adiciona src ao path
sys.path.insert(0, str(Path(__file__).parent / "src"))

from aws_collector import collect_all
from rules import evaluate
import report_html
import log_detector

SAMPLE_LOGS = Path(__file__).parent / "samples" / "cloudtrail_ataque_simulado.json"

# ─────────────────────────────────────────────
# Dados mock para testes sem credenciais AWS
# ─────────────────────────────────────────────

MOCK_DATA = {
    "collected_at": datetime.now(timezone.utc).isoformat(),
    "region": "us-east-1",
    "IAM": {
        "Users": [
            {
                "UserName": "admin-user",
                "UserId": "AIDAXXX",
                "Arn": "arn:aws:iam::123456789012:user/admin-user",
                "CreateDate": "2023-01-15T10:00:00+00:00",
                "PasswordLastUsed": "2024-12-01T08:00:00+00:00",
                "MFAEnabled": False,  # ⚠️ vulnerabilidade
                "AccessKeys": [{"AccessKeyId": "AKIAXXX", "Status": "Active", "CreateDate": "2023-01-15T10:00:00+00:00"}],
                "InlinePolicies": [],
                "AttachedPolicies": ["AdministratorAccess"],  # ⚠️ permissão excessiva
            }
        ],
        "Roles": [
            {   # ✅ role de serviço: não deve gerar alerta
                "RoleName": "lambda-exec",
                "Arn": "arn:aws:iam::123456789012:role/lambda-exec",
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
            },
            {   # ⚠️ qualquer conta AWS pode assumir
                "RoleName": "debug-access",
                "Arn": "arn:aws:iam::123456789012:role/debug-access",
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]},
            },
            {   # ⚠️ terceiro sem ExternalId
                "RoleName": "vendor-monitoring",
                "Arn": "arn:aws:iam::123456789012:role/vendor-monitoring",
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::210987654321:root"}, "Action": "sts:AssumeRole"}]},
            },
        ],
        "CustomerPolicies": [
            {   # ⚠️ *:*
                "PolicyName": "legacy-full-access",
                "Arn": "arn:aws:iam::123456789012:policy/legacy-full-access",
                "AttachmentCount": 2,
                "Document": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
            },
            {   # ✅ política restrita
                "PolicyName": "s3-read-reports",
                "Arn": "arn:aws:iam::123456789012:policy/s3-read-reports",
                "AttachmentCount": 1,
                "Document": {"Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::reports/*"}]},
            },
        ],
        # Formato do credential report do IAM (campos relevantes)
        "CredentialReport": [
            {"user": "<root_account>", "user_creation_time": "2022-03-01T00:00:00+00:00",
             "password_enabled": "not_supported", "password_last_used": "2024-11-30T09:00:00+00:00",
             "mfa_active": "false",                                   # ⚠️ root sem MFA
             "access_key_1_active": "true", "access_key_1_last_rotated": "2022-03-01T00:00:00+00:00",  # ⚠️ chave do root
             "access_key_1_last_used_date": "2024-10-01T00:00:00+00:00",
             "access_key_2_active": "false", "access_key_2_last_rotated": "N/A", "access_key_2_last_used_date": "N/A"},
            {"user": "admin-user", "user_creation_time": "2023-01-15T10:00:00+00:00",
             "password_enabled": "true", "password_last_used": "2024-12-01T08:00:00+00:00",
             "mfa_active": "false",
             "access_key_1_active": "true", "access_key_1_last_rotated": "2023-01-15T10:00:00+00:00",  # ⚠️ chave antiga
             "access_key_1_last_used_date": "N/A",                                                       # ⚠️ nunca usada
             "access_key_2_active": "false", "access_key_2_last_rotated": "N/A", "access_key_2_last_used_date": "N/A"},
        ],
        "PasswordPolicy": "Not configured",  # ⚠️ vulnerabilidade
    },
    "EC2": {
        "SecurityGroups": [
            {
                "GroupId": "sg-0abc123",
                "GroupName": "launch-wizard-1",
                "VpcId": "vpc-0abc",
                "Description": "launch-wizard-1 created",
                "InboundRules": [
                    {
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpProtocol": "tcp",
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],  # ⚠️ SSH público
                    },
                    {
                        "FromPort": 3389,
                        "ToPort": 3389,
                        "IpProtocol": "tcp",
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],  # ⚠️ RDP público
                    },
                ],
                "OutboundRules": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
            }
        ],
        "Instances": [
            {
                "InstanceId": "i-0abc123",
                "InstanceType": "t3.micro",
                "State": "running",
                "PublicIpAddress": "54.123.45.67",
                "PrivateIpAddress": "10.0.1.5",
                "SecurityGroups": ["sg-0abc123"],
                "IamInstanceProfile": None,
                "Tags": {"Name": "WebServer"},
                "LaunchTime": "2024-11-01T12:00:00+00:00",
                "MetadataOptions": {"HttpTokens": "optional"},  # ⚠️ IMDSv1 ativo
            }
        ],
        "VPCs": [{"VpcId": "vpc-0abc", "CidrBlock": "10.0.0.0/16", "IsDefault": True, "State": "available"}],
    },
    "S3": {
        "Buckets": [
            {
                "Name": "my-app-data-bucket",
                "CreationDate": "2023-06-01T00:00:00+00:00",
                "PublicAccessBlock": "Not configured",  # ⚠️ vulnerabilidade
                "Versioning": "Disabled",
                "Encryption": "None",  # ⚠️ sem encriptação
                "Logging": "Disabled",
            }
        ]
    },
    "CloudTrail": {
        "Trails": [
            {
                "Name": "management-events",
                "S3BucketName": "my-cloudtrail-logs",
                "IsMultiRegionTrail": False,  # ⚠️ apenas uma região
                "LogFileValidationEnabled": False,  # ⚠️ sem validação
                "CloudWatchLogsLogGroupArn": None,
                "Status": {"IsLogging": True, "LatestDeliveryTime": "2025-05-20T12:00:00"},
            }
        ]
    },
    "RDS": {
        "DBInstances": [
            {
                "DBInstanceIdentifier": "prod-db",
                "DBInstanceClass": "db.t3.micro",
                "Engine": "mysql",
                "EngineVersion": "8.0.32",
                "PubliclyAccessible": True,  # ⚠️ banco público
                "StorageEncrypted": False,   # ⚠️ sem encriptação
                "MultiAZ": False,
                "BackupRetentionPeriod": 0,  # ⚠️ sem backup
                "DBInstanceStatus": "available",
                "VpcSecurityGroups": ["sg-0abc123"],
            }
        ]
    },
}


def main():
    parser = argparse.ArgumentParser(description="CSPM AWS: postura de configuração + detecção em logs do CloudTrail")
    parser.add_argument("--mock", action="store_true", help="Usa dados mock (sem credenciais AWS)")
    parser.add_argument("--file", type=str, help="Carrega snapshot de um arquivo JSON")
    parser.add_argument("--collect-only", action="store_true", help="Só coleta dados da AWS, não envia ao CrewAI")
    parser.add_argument("--region", type=str, default="us-east-1", help="Região AWS")
    parser.add_argument("--profile", type=str, help="AWS CLI profile name")
    parser.add_argument("--check-crew", action="store_true", help="Verifica se o crew está online")
    parser.add_argument("--ai", action="store_true", help="Também envia o snapshot ao agente CrewAI (opcional)")
    parser.add_argument("--logs", type=str, help="Arquivo de eventos do CloudTrail (JSON com 'Records')")
    parser.add_argument("--logs-hours", type=int, default=24, help="Horas de eventos lidos via LookupEvents na coleta real")
    parser.add_argument("--no-logs", action="store_true", help="Não analisa logs do CloudTrail")
    parser.add_argument("--html", type=str, default="cspm_report.html", help="Caminho do painel HTML gerado")
    args = parser.parse_args()

    # Verificar se o crew está online
    if args.check_crew:
        print("Verificando conectividade com o CrewAI...")
        try:
            from crewai_client import get_crew_inputs
            inputs = get_crew_inputs()
            print("✅ Crew online!")
            print("Inputs esperados:", json.dumps(inputs, indent=2))
        except Exception as e:
            print(f"❌ Erro: {e}")
        return

    # Coleta de dados
    if args.mock:
        print("Modo MOCK ativado — usando dados de exemplo com vulnerabilidades intencionais.")
        aws_data = MOCK_DATA

    elif args.file:
        print(f"Carregando snapshot de: {args.file}")
        with open(args.file) as f:
            aws_data = json.load(f)

    else:
        print("Coletando dados reais da AWS...")
        try:
            aws_data = collect_all(profile_name=args.profile, region=args.region)
        except Exception as e:
            print(f"\n❌ Erro na coleta AWS: {e}")
            print("Dica: Configure as credenciais AWS com 'aws configure' ou defina as variáveis:")
            print("  export AWS_ACCESS_KEY_ID=...")
            print("  export AWS_SECRET_ACCESS_KEY=...")
            sys.exit(1)

    # Se --collect-only, salva e para aqui
    if args.collect_only:
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        filename = f"aws_snapshot_{ts}.json"
        with open(filename, "w") as f:
            json.dump(aws_data, f, indent=2, default=str)
        print(f"✅ Snapshot salvo em {filename}")
        return

    # 1. Postura: avaliação determinística (não precisa de token nem internet)
    result = evaluate(aws_data)
    print(f"\n[Postura] {result['total']} findings: " + ", ".join(f"{k}={v}" for k, v in result["summary"].items()))
    for f in result["findings"]:
        print(f"  [{f['severity']:<8}] {f['service']:<10} {f['title']} ({f['resource']})")

    # 2. Ameaças: detecção em eventos do CloudTrail
    logs = None
    if not args.no_logs:
        try:
            if args.logs or args.mock:
                path = args.logs or SAMPLE_LOGS
                print(f"\nLendo eventos do CloudTrail de {path}")
                records = log_detector.load_file(path)
            else:
                from aws_collector import get_session
                print(f"\nLendo eventos do CloudTrail das últimas {args.logs_hours}h (LookupEvents)...")
                records = log_detector.collect_events(get_session(args.profile, args.region), args.logs_hours)
            logs = log_detector.detect(records)
            # Liga alerta de log a finding de configuração no mesmo recurso
            for a in logs["alerts"]:
                for f in result["findings"]:
                    if a.get("resource") == f["resource"] and a.get("posture_rule") in (None, f["rule_id"]):
                        a["related"] = f["title"]
                        break
            print(f"[Ameaças] {logs['events_analyzed']} eventos, {logs['total']} alertas")
            for a in logs["alerts"]:
                print(f"  {a['time']} [{a['severity']:<8}] {a['title']} · {a['technique']} · {a['actor']} @ {a['source_ip']}")
        except Exception as e:
            print(f"  ⚠️  Não foi possível analisar logs: {e}")

    report_html.save(result, args.html, demo=args.mock, logs=logs)
    print(f"\n✅ Painel salvo em {args.html}")

    # Opcional: resumo em linguagem natural pelo agente CrewAI
    if args.ai:
        from crewai_client import run_full_scan
        print("\nEnviando ao CrewAI para o resumo...")
        try:
            ai = run_full_scan({**aws_data, "findings": result["findings"]})
            print("\n" + "=" * 60 + "\nRESUMO DO AGENTE\n" + "=" * 60)
            print(ai["report"])
        except Exception as e:
            print(f"\n❌ Erro ao executar crew: {e}")
            sys.exit(1)

if __name__ == "__main__":
    main()
