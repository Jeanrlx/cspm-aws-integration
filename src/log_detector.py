"""
log_detector.py
Detecção de ameaças em eventos do CloudTrail.

Entrada: lista de registros no formato do CloudTrail (o mesmo do arquivo
entregue no S3, campo "Records"). Pode vir de um arquivo local ou da API
LookupEvents (ver collect_events). Cada regra gera um alerta com severidade,
técnica do MITRE ATT&CK, quem fez, de onde e os eventos que a dispararam.
"""

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

BRUTE_FORCE_MIN = 5            # falhas de login
BRUTE_FORCE_WINDOW = timedelta(minutes=10)
RECON_MIN = 5                  # erros de acesso negado
RECON_WINDOW = timedelta(minutes=5)
ACCESS_DENIED = {"AccessDenied", "Client.UnauthorizedOperation", "UnauthorizedOperation"}
ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"
TRAIL_TAMPER = {"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"}


def _ts(r):
    return datetime.strptime(r["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def actor(r):
    ui = r.get("userIdentity", {})
    if ui.get("type") == "Root":
        return "root"
    if ui.get("type") == "AssumedRole":
        return "role/" + ui.get("sessionContext", {}).get("sessionIssuer", {}).get("userName", "?")
    return ui.get("userName") or ui.get("arn", "?")


def _alert(rule_id, severity, title, technique, records, detail, resource=None):
    first = records[0]
    return {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "technique": technique,
        "actor": actor(first),
        "source_ip": first.get("sourceIPAddress"),
        "time": first["eventTime"],
        "detail": detail,
        "resource": resource,
        "events": [f'{r["eventTime"]} {r["eventName"]}' + (f' ({r["errorCode"]})' if r.get("errorCode") else "")
                   for r in records],
    }


def _window_groups(records, key, window, minimum):
    """Agrupa por chave e devolve janelas com pelo menos `minimum` eventos."""
    out = []
    by_key = defaultdict(list)
    for r in records:
        by_key[key(r)].append(r)
    for k, evs in by_key.items():
        evs.sort(key=_ts)
        i = 0
        while i < len(evs):
            j = i
            while j + 1 < len(evs) and _ts(evs[j + 1]) - _ts(evs[i]) <= window:
                j += 1
            if j - i + 1 >= minimum:
                out.append((k, evs[i:j + 1]))
                i = j + 1
            else:
                i += 1
    return out


def detect(records):
    alerts = []
    logins = [r for r in records if r.get("eventName") == "ConsoleLogin"]
    failed = [r for r in logins if (r.get("responseElements") or {}).get("ConsoleLogin") == "Failure"]
    ok = [r for r in logins if (r.get("responseElements") or {}).get("ConsoleLogin") == "Success"]

    # 1. Força bruta e login logo depois
    for (who, ip), evs in _window_groups(failed, lambda r: (actor(r), r.get("sourceIPAddress")),
                                          BRUTE_FORCE_WINDOW, BRUTE_FORCE_MIN):
        alerts.append(_alert("CT-BRUTEFORCE", "HIGH", f"Força bruta no console ({len(evs)} falhas)",
                             "T1110 Brute Force", evs,
                             f"{len(evs)} logins falhos de {who} a partir de {ip} em até "
                             f"{int(BRUTE_FORCE_WINDOW.total_seconds() // 60)} min."))
        last = _ts(evs[-1])
        for s in ok:
            if actor(s) == who and s.get("sourceIPAddress") == ip and timedelta(0) <= _ts(s) - last <= timedelta(minutes=30):
                alerts.append(_alert("CT-BRUTE-SUCCESS", "CRITICAL", "Login com sucesso após força bruta",
                                     "T1078.004 Valid Accounts: Cloud Accounts", [s],
                                     f"Mesmo usuário e IP das falhas; possível credencial comprometida."))

    # 2. Root e login sem MFA
    for s in ok:
        mfa = (s.get("additionalEventData") or {}).get("MFAUsed")
        if s.get("userIdentity", {}).get("type") == "Root":
            alerts.append(_alert("CT-ROOT-LOGIN", "HIGH", "Login do usuário root" + (" sem MFA" if mfa == "No" else ""),
                                 "T1078.004 Valid Accounts: Cloud Accounts", [s],
                                 "Uso do root deve ser raro e esperado; confirmar com o dono da conta."))
        elif mfa == "No":
            alerts.append(_alert("CT-NO-MFA", "MEDIUM", "Login no console sem MFA",
                                 "T1078.004 Valid Accounts: Cloud Accounts", [s],
                                 f"{actor(s)} entrou sem MFA a partir de {s.get('sourceIPAddress')}."))

    # 3. Rajada de acesso negado (reconhecimento)
    denied = [r for r in records if r.get("errorCode") in ACCESS_DENIED]
    for who, evs in _window_groups(denied, actor, RECON_WINDOW, RECON_MIN):
        services = sorted({r["eventSource"].split(".")[0] for r in evs})
        alerts.append(_alert("CT-RECON", "MEDIUM", f"Rajada de acesso negado ({len(evs)} chamadas)",
                             "T1580 Cloud Infrastructure Discovery (possível)", evs,
                             f"{who} tentou {len(services)} serviços sem permissão: {', '.join(services)}."))

    # 4. Persistência e privilégio, 5. firewall, 6. logs
    for r in records:
        if r.get("errorCode"):
            continue
        name, req = r.get("eventName"), r.get("requestParameters") or {}
        if name == "CreateUser":
            alerts.append(_alert("CT-CREATE-USER", "MEDIUM", f"Usuário IAM criado: {req.get('userName')}",
                                 "T1136.003 Create Account: Cloud Account", [r],
                                 "Confirmar se a criação foi planejada."))
        elif name in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy") and req.get("policyArn") == ADMIN_POLICY:
            target = req.get("userName") or req.get("roleName") or req.get("groupName")
            alerts.append(_alert("CT-ADMIN-ATTACH", "HIGH", f"AdministratorAccess anexada a {target}",
                                 "T1098.003 Account Manipulation: Additional Cloud Roles", [r],
                                 "Permissão total concedida; verificar quem pediu."))
        elif name == "CreateAccessKey" and req.get("userName") and req.get("userName") != actor(r):
            alerts.append(_alert("CT-KEY-OTHER", "HIGH", f"Access key criada para outro usuário ({req.get('userName')})",
                                 "T1098.001 Account Manipulation: Additional Cloud Credentials", [r],
                                 f"{actor(r)} gerou credencial para {req.get('userName')}."))
        elif name == "AuthorizeSecurityGroupIngress":
            for p in (req.get("ipPermissions") or {}).get("items", []):
                cidrs = [x.get("cidrIp") for x in (p.get("ipRanges") or {}).get("items", [])]
                cidrs += [x.get("cidrIpv6") for x in (p.get("ipv6Ranges") or {}).get("items", [])]
                if "0.0.0.0/0" in cidrs or "::/0" in cidrs:
                    al = _alert("CT-SG-OPEN", "HIGH",
                                         f"Security group aberto para a internet (porta {p.get('fromPort')})",
                                         "T1562.007 Impair Defenses: Disable or Modify Cloud Firewall", [r],
                                         f"{req.get('groupId')} liberado para qualquer origem.",
                                         resource=req.get("groupId"))
                    al["posture_rule"] = f"EC2-OPEN-{p.get('fromPort')}"
                    alerts.append(al)
        elif name in TRAIL_TAMPER:
            alerts.append(_alert("CT-TRAIL-TAMPER", "CRITICAL", f"CloudTrail alterado: {name}",
                                 "T1562.008 Impair Defenses: Disable or Modify Cloud Logs", [r],
                                 f"Trail {str(req.get('name', '')).split('/')[-1]} afetada; a coleta de evidência para."))

    alerts.sort(key=lambda a: a["time"])
    summary = {s: sum(a["severity"] == s for a in alerts) for s in SEVERITY_ORDER}
    times = sorted(r["eventTime"] for r in records)
    return {
        "events_analyzed": len(records),
        "period": [times[0], times[-1]] if times else [None, None],
        "summary": summary,
        "total": len(alerts),
        "alerts": alerts,
    }


def load_file(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data["Records"] if isinstance(data, dict) else data


def collect_events(session, hours=24):
    """Lê eventos de gerenciamento recentes via LookupEvents (até 90 dias, uma região)."""
    ct = session.client("cloudtrail")
    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    records = []
    for page in ct.get_paginator("lookup_events").paginate(StartTime=start):
        for e in page["Events"]:
            records.append(json.loads(e["CloudTrailEvent"]))
    return records
