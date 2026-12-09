"""
rules.py
Checagens determinísticas sobre o snapshot coletado por aws_collector.py.

Cada regra olha um campo do snapshot e gera um "finding" com severidade,
recurso afetado, referência (quando existe) e como corrigir.
Referências: controle do AWS Security Hub e requisito do CIS AWS Foundations
Benchmark v5.0.0, conforme a tabela de mapeamento da documentação da AWS.
Regras sem referência oficial são marcadas como "boa prática".
"""

from datetime import datetime, timezone

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
KEY_MAX_AGE_DAYS = 90      # Security Hub IAM.3
UNUSED_DAYS = 45           # Security Hub IAM.22
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _finding(rule_id, service, severity, resource, title, detail, remediation, ref=None):
    return {
        "rule_id": rule_id,
        "service": service,
        "severity": severity,
        "resource": resource,
        "title": title,
        "detail": detail,
        "remediation": remediation,
        "reference": ref or "Boa prática",
    }


# ── Helpers de IAM ───────────────────────────

def _date(v):
    if not v or v in ("N/A", "no_information", "not_supported"):
        return None
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


def _days(since, now):
    d = _date(since)
    return None if d is None else (now - d).days


def _as_list(x):
    return x if isinstance(x, list) else [x]


def _full_admin(doc):
    """True se algum statement Allow concede Action '*' em Resource '*'."""
    for st in _as_list((doc or {}).get("Statement", [])):
        if st.get("Effect") == "Allow" and "*" in _as_list(st.get("Action", [])) \
                and "*" in _as_list(st.get("Resource", [])):
            return True
    return False


def _trust_issues(role):
    """Problemas no trust policy: qualquer conta (*) ou outra conta sem ExternalId."""
    own = role.get("Arn", "::::").split(":")[4]
    out = []
    for st in _as_list((role.get("AssumeRolePolicyDocument") or {}).get("Statement", [])):
        if st.get("Effect") != "Allow":
            continue
        pr = st.get("Principal")
        aws = _as_list(pr.get("AWS", [])) if isinstance(pr, dict) else _as_list(pr)
        cond = st.get("Condition") or {}
        if "*" in aws and not cond:
            out.append(("public", "*"))
            continue
        has_ext = any("sts:ExternalId" in v for v in cond.values() if isinstance(v, dict))
        for a in aws:
            acct = a.split(":")[4] if a.startswith("arn:") else a
            if acct.isdigit() and acct != own and not has_ext:
                out.append(("cross", acct))
    return out


# ── IAM ──────────────────────────────────────

def check_iam(iam, now=None):
    now = now or datetime.now(timezone.utc)
    out = []
    for u in iam.get("Users", []):
        name = u.get("UserName")
        has_console = u.get("PasswordLastUsed") not in (None, "Never")
        if has_console and not u.get("MFAEnabled"):
            out.append(_finding(
                "IAM-MFA", "IAM", "HIGH", f"user/{name}",
                "Usuário com acesso ao console sem MFA",
                "O usuário já usou senha no console e não tem dispositivo MFA.",
                "Habilitar MFA para o usuário (IAM > Users > Security credentials).",
                "Security Hub IAM.5 · CIS 1.9",
            ))
        if "AdministratorAccess" in u.get("AttachedPolicies", []):
            out.append(_finding(
                "IAM-ADMIN", "IAM", "HIGH", f"user/{name}",
                "Usuário com AdministratorAccess",
                "Permissão total anexada diretamente ao usuário.",
                "Aplicar menor privilégio: trocar por política restrita ou role assumida quando necessário.",
            ))
        if "AWSCloudShellFullAccess" in u.get("AttachedPolicies", []):
            out.append(_finding(
                "IAM-CLOUDSHELL", "IAM", "LOW", f"user/{name}",
                "Usuário com AWSCloudShellFullAccess",
                "Permite subir e baixar arquivos pelo CloudShell, um caminho para exfiltração.",
                "Remover a política e dar acesso ao CloudShell só a quem precisa, com política restrita.",
                "Security Hub IAM.27 · CIS 1.21",
            ))
        for pname, doc in (u.get("InlinePolicyDocuments") or {}).items():
            if _full_admin(doc):
                out.append(_finding(
                    "IAM-INLINE-ADMIN", "IAM", "HIGH", f"user/{name}",
                    f"Política inline com acesso total (*:*): {pname}",
                    "Statement Allow com Action '*' e Resource '*' direto no usuário.",
                    "Apagar a política inline e conceder só as ações necessárias via grupo.",
                ))
        if u.get("AttachedPolicies") or u.get("InlinePolicies"):
            out.append(_finding(
                "IAM-DIRECT", "IAM", "LOW", f"user/{name}",
                "Políticas anexadas direto no usuário",
                "Permissões deveriam vir de grupos ou roles, não do usuário.",
                "Mover as políticas para um grupo IAM e adicionar o usuário ao grupo.",
                "Security Hub IAM.2 · CIS 1.14",
            ))

    pp = iam.get("PasswordPolicy")
    if not isinstance(pp, dict):
        out.append(_finding(
            "IAM-PWPOLICY", "IAM", "MEDIUM", "account",
            "Sem política de senha na conta",
            "Nenhuma política de senha configurada para usuários IAM.",
            "Criar política com tamanho mínimo 14 e bloqueio de reuso.",
            "Security Hub IAM.15/IAM.16 · CIS 1.7/1.8",
        ))
    else:
        if pp.get("MinimumPasswordLength", 0) < 14:
            out.append(_finding(
                "IAM-PWLEN", "IAM", "MEDIUM", "account",
                "Senha mínima menor que 14 caracteres",
                f"Tamanho mínimo atual: {pp.get('MinimumPasswordLength')}.",
                "Definir MinimumPasswordLength >= 14.",
                "Security Hub IAM.15 · CIS 1.7",
            ))
        if not pp.get("PasswordReusePrevention"):
            out.append(_finding(
                "IAM-PWREUSE", "IAM", "LOW", "account",
                "Política de senha permite reuso",
                "PasswordReusePrevention não está definido.",
                "Definir PasswordReusePrevention (ex.: 24).",
                "Security Hub IAM.16 · CIS 1.8",
            ))
    # Políticas do cliente com *:*
    for pol in iam.get("CustomerPolicies", []):
        if _full_admin(pol.get("Document")):
            out.append(_finding(
                "IAM-POLICY-ADMIN", "IAM", "HIGH", pol.get("PolicyName"),
                "Política gerenciada com acesso total (*:*)",
                f"Anexada a {pol.get('AttachmentCount', 0)} identidade(s).",
                "Reescrever com as ações e recursos realmente usados (IAM Access Analyzer ajuda a gerar).",
                "Security Hub IAM.1",
            ))

    # Trust policy das roles
    for role in iam.get("Roles", []):
        for kind, who in _trust_issues(role):
            if kind == "public":
                out.append(_finding(
                    "IAM-TRUST-PUBLIC", "IAM", "CRITICAL", f"role/{role['RoleName']}",
                    "Role pode ser assumida por qualquer conta AWS",
                    "Trust policy com Principal '*' e sem Condition.",
                    "Restringir o Principal às contas ou serviços esperados.",
                ))
            else:
                out.append(_finding(
                    "IAM-TRUST-EXTID", "IAM", "MEDIUM", f"role/{role['RoleName']}",
                    f"Role confia em outra conta ({who}) sem ExternalId",
                    "Acesso entre contas sem sts:ExternalId fica exposto ao problema do confused deputy.",
                    "Exigir sts:ExternalId na Condition quando a conta é de terceiro.",
                ))

    # Credential report: root, idade de chaves, credenciais sem uso
    for row in iam.get("CredentialReport", []):
        who = row.get("user")
        if who == "<root_account>":
            if row.get("mfa_active") != "true":
                out.append(_finding(
                    "IAM-ROOT-MFA", "IAM", "CRITICAL", "root",
                    "Usuário root sem MFA",
                    "A conta mais poderosa entra só com senha.",
                    "Ativar MFA (de preferência hardware) no root.",
                    "Security Hub IAM.9 · CIS 1.4",
                ))
            if "true" in (row.get("access_key_1_active"), row.get("access_key_2_active")):
                out.append(_finding(
                    "IAM-ROOT-KEYS", "IAM", "CRITICAL", "root",
                    "Usuário root com access key ativa",
                    "Chave programática do root não pode ter o acesso restringido.",
                    "Apagar as access keys do root e usar usuários ou roles.",
                    "Security Hub IAM.4 · CIS 1.3",
                ))
            continue
        for n in ("1", "2"):
            if row.get(f"access_key_{n}_active") != "true":
                continue
            age = _days(row.get(f"access_key_{n}_last_rotated"), now)
            if age is not None and age > KEY_MAX_AGE_DAYS:
                out.append(_finding(
                    "IAM-KEY-AGE", "IAM", "MEDIUM", f"user/{who}",
                    f"Access key {n} sem rotação há {age} dias",
                    f"Limite recomendado: {KEY_MAX_AGE_DAYS} dias.",
                    "Criar chave nova, trocar nos sistemas e desativar a antiga.",
                    "Security Hub IAM.3 · CIS 1.13",
                ))
            used = _days(row.get(f"access_key_{n}_last_used_date"), now)
            if (used is None and age is not None and age > UNUSED_DAYS) or (used or 0) > UNUSED_DAYS:
                out.append(_finding(
                    "IAM-KEY-UNUSED", "IAM", "LOW", f"user/{who}",
                    f"Access key {n} ativa e sem uso há mais de {UNUSED_DAYS} dias",
                    "Credencial esquecida é alvo fácil se vazar.",
                    "Desativar e depois apagar a chave.",
                    "Security Hub IAM.22 · CIS 1.11",
                ))
        if row.get("password_enabled") == "true":
            used = _days(row.get("password_last_used"), now)
            created = _days(row.get("user_creation_time"), now)
            if (used is None and (created or 0) > UNUSED_DAYS) or (used or 0) > UNUSED_DAYS:
                out.append(_finding(
                    "IAM-PW-UNUSED", "IAM", "LOW", f"user/{who}",
                    f"Senha de console sem uso há mais de {UNUSED_DAYS} dias",
                    "Acesso ao console que ninguém usa.",
                    "Remover o login de console do usuário.",
                    "Security Hub IAM.22 · CIS 1.11",
                ))
    return out


# ── EC2 ──────────────────────────────────────

def _open_ports(rule):
    """Portas administrativas expostas por uma regra de entrada."""
    proto = rule.get("IpProtocol")
    if proto == "-1":
        return list(ADMIN_PORTS)
    if proto not in ("tcp", "6"):
        return []
    lo, hi = rule.get("FromPort", 0), rule.get("ToPort", 65535)
    return [p for p in ADMIN_PORTS if lo <= p <= hi]


def check_ec2(ec2):
    out = []
    for sg in ec2.get("SecurityGroups", []):
        for rule in sg.get("InboundRules", []):
            v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in rule.get("IpRanges", []))
            v6 = any(r.get("CidrIpv6") == "::/0" for r in rule.get("Ipv6Ranges", []))
            if not (v4 or v6):
                continue
            for port in _open_ports(rule):
                src = "0.0.0.0/0" if v4 else "::/0"
                out.append(_finding(
                    f"EC2-OPEN-{port}", "EC2", "CRITICAL", sg["GroupId"],
                    f"{ADMIN_PORTS[port]} ({port}) aberto para a internet",
                    f"Security group {sg.get('GroupName')} aceita {src} na porta {port}.",
                    "Restringir a origem a IPs conhecidos ou usar SSM Session Manager / bastion.",
                    "Security Hub EC2.53 · CIS 5.3" if v4 else "Security Hub EC2.54 · CIS 5.4",
                ))
    for i in ec2.get("Instances", []):
        if i.get("MetadataOptions", {}).get("HttpTokens") != "required":
            out.append(_finding(
                "EC2-IMDSV1", "EC2", "MEDIUM", i["InstanceId"],
                "Instância aceita IMDSv1",
                "HttpTokens não é 'required'; o IMDSv1 facilita roubo de credenciais via SSRF.",
                "Exigir IMDSv2 (HttpTokens=required).",
                "Security Hub EC2.8 · CIS 5.7",
            ))
    return out


# ── S3 ───────────────────────────────────────

def check_s3(s3):
    out = []
    for b in s3.get("Buckets", []):
        pab = b.get("PublicAccessBlock")
        if not isinstance(pab, dict) or not all(pab.values()):
            out.append(_finding(
                "S3-PAB", "S3", "HIGH", b["Name"],
                "Bucket sem bloqueio de acesso público completo",
                "Block Public Access ausente ou parcial no bucket.",
                "Ativar as quatro opções de Block Public Access.",
                "Security Hub S3.8 · CIS 2.1.4",
            ))
        if b.get("Encryption") in (None, "None"):
            out.append(_finding(
                "S3-ENC", "S3", "MEDIUM", b["Name"],
                "Bucket sem criptografia padrão configurada",
                "Nenhuma regra de criptografia padrão retornada.",
                "Configurar SSE-S3 ou SSE-KMS como padrão.",
            ))
        if b.get("Versioning") != "Enabled":
            out.append(_finding(
                "S3-VERSION", "S3", "LOW", b["Name"],
                "Versionamento desativado",
                "Objetos apagados ou sobrescritos não podem ser recuperados.",
                "Ativar versionamento no bucket.",
            ))
        if b.get("Logging") == "Disabled":
            out.append(_finding(
                "S3-LOG", "S3", "LOW", b["Name"],
                "Logs de acesso do bucket desativados",
                "Sem server access logging, fica difícil investigar acessos.",
                "Ativar server access logging para outro bucket.",
            ))
    return out


# ── CloudTrail ───────────────────────────────

def check_cloudtrail(ct):
    out = []
    trails = ct.get("Trails", [])
    if not trails:
        out.append(_finding(
            "CT-NONE", "CloudTrail", "CRITICAL", "account",
            "Nenhuma trail do CloudTrail",
            "Sem trail, não há registro persistente das chamadas de API.",
            "Criar uma trail multi-região.",
            "Security Hub CloudTrail.1 · CIS 3.1",
        ))
        return out
    if not any(t.get("IsMultiRegionTrail") for t in trails):
        out.append(_finding(
            "CT-MULTI", "CloudTrail", "HIGH", "account",
            "Nenhuma trail multi-região",
            "Atividade em outras regiões pode passar sem registro.",
            "Ativar IsMultiRegionTrail em uma trail.",
            "Security Hub CloudTrail.1 · CIS 3.1",
        ))
    for t in trails:
        if not t.get("LogFileValidationEnabled"):
            out.append(_finding(
                "CT-VALID", "CloudTrail", "MEDIUM", t["Name"],
                "Validação de integridade dos logs desativada",
                "Sem validação, não dá para provar que os logs não foram alterados.",
                "Ativar log file validation na trail.",
                "Security Hub CloudTrail.4 · CIS 3.2",
            ))
        status = t.get("Status") or {}
        if status and not status.get("IsLogging"):
            out.append(_finding(
                "CT-STOPPED", "CloudTrail", "CRITICAL", t["Name"],
                "Trail parada",
                "A trail existe mas não está registrando eventos.",
                "Reativar o logging (StartLogging) e investigar quem parou.",
            ))
    return out


# ── RDS ──────────────────────────────────────

def check_rds(rds):
    out = []
    for db in rds.get("DBInstances", []):
        name = db["DBInstanceIdentifier"]
        if db.get("PubliclyAccessible"):
            out.append(_finding(
                "RDS-PUBLIC", "RDS", "CRITICAL", name,
                "Banco de dados acessível publicamente",
                "PubliclyAccessible=true.",
                "Desativar acesso público e manter o banco em subnets privadas.",
                "Security Hub RDS.2 · CIS 2.2.3",
            ))
        if not db.get("StorageEncrypted"):
            out.append(_finding(
                "RDS-ENC", "RDS", "HIGH", name,
                "Banco sem criptografia em repouso",
                "StorageEncrypted=false.",
                "Criar snapshot criptografado e restaurar a partir dele.",
                "Security Hub RDS.3 · CIS 2.2.1",
            ))
        if db.get("BackupRetentionPeriod", 0) == 0:
            out.append(_finding(
                "RDS-BACKUP", "RDS", "MEDIUM", name,
                "Backups automáticos desativados",
                "BackupRetentionPeriod=0.",
                "Definir retenção de backup (ex.: 7 dias).",
            ))
        if not db.get("MultiAZ"):
            out.append(_finding(
                "RDS-MULTIAZ", "RDS", "LOW", name,
                "Banco sem Multi-AZ",
                "Uma falha na zona derruba o banco.",
                "Ativar Multi-AZ em ambientes de produção.",
                "Security Hub RDS.5 · CIS 2.2.4",
            ))
    return out


CHECKS = {
    "IAM": check_iam,
    "EC2": check_ec2,
    "S3": check_s3,
    "CloudTrail": check_cloudtrail,
    "RDS": check_rds,
}


def evaluate(snapshot: dict) -> dict:
    """Roda todas as regras e devolve findings ordenados + resumo."""
    findings, skipped = [], []
    for service, fn in CHECKS.items():
        data = snapshot.get(service)
        if not isinstance(data, dict) or "error" in data:
            skipped.append(service)
            continue
        if service == "IAM":
            now = _date(snapshot.get("collected_at")) or datetime.now(timezone.utc)
            findings.extend(fn(data, now))
        else:
            findings.extend(fn(data))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["service"]))
    summary = {s: sum(f["severity"] == s for f in findings) for s in SEVERITY_ORDER}
    return {
        "collected_at": snapshot.get("collected_at"),
        "region": snapshot.get("region"),
        "summary": summary,
        "total": len(findings),
        "skipped_services": skipped,
        "findings": findings,
    }
