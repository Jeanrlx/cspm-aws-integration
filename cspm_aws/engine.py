"""Motor: coleta o inventário e roda as checagens sobre ele."""

from __future__ import annotations

import fnmatch
import functools
import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from .checks import Ctx, load_all
from .collectors import GLOBAL, REGIONAL
from .collectors._util import normalize
from .models import Finding, ScanResult, Status

log = logging.getLogger("cspm_aws")
SCHEMA_VERSION = 1


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _error_text(e: Exception) -> str:
    if isinstance(e, ClientError):
        err = e.response.get("Error", {})
        return f"{err.get('Code', 'ClientError')}: {err.get('Message', '')}".strip()
    return f"{type(e).__name__}: {e}"


def build_inventory(session, regions: list, services: set | None = None, workers: int = 8,
                    progress=None) -> dict:
    """Coleta global e regional em paralelo. Falha de um serviço não para as outras."""
    account_id = session.account_id()
    inv = {
        "schema": SCHEMA_VERSION,
        "account_id": account_id,
        "collected_at": _now(),
        "regions": regions,
        "global": {},
        "regional": {r: {} for r in regions},
        "errors": [],
    }
    jobs = []
    for name, fn in GLOBAL.items():
        if services is None or name in services:
            if name == "s3":
                fn = functools.partial(fn, account_id=account_id)
            jobs.append((name, None, fn))
    for region in regions:
        for name, fn in REGIONAL.items():
            if services is None or name in services:
                jobs.append((name, region, fn))

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(fn, session, region): (name, region) for name, region, fn in jobs}
        for done, fut in enumerate(as_completed(futures), 1):
            name, region = futures[fut]
            if progress:
                progress(done, len(futures), f"{name} {region or 'global'}")
            try:
                data = normalize(fut.result())
                if region is None:
                    inv["global"][name] = data
                else:
                    inv["regional"][region][name] = data
                log.info("coletado %s %s", name, region or "global")
            except Exception as e:  # noqa: BLE001 - registrar e seguir é o comportamento desejado
                inv["errors"].append({"service": name, "region": region or "global", "error": _error_text(e)})
                log.warning("falha ao coletar %s %s: %s", name, region or "global", _error_text(e))
    inv["errors"].sort(key=lambda e: (e["service"], e["region"]))
    return inv


def _missing(inv, check, region) -> list:
    out = []
    for svc in check.meta.requires:
        if svc in GLOBAL:
            if svc not in inv["global"]:
                out.append(svc)
        elif check.meta.scope == "global":
            if not any(svc in d for d in inv["regional"].values()):
                out.append(svc)
        elif svc not in inv["regional"].get(region, {}):
            out.append(svc)
    return out


@functools.lru_cache(maxsize=1)
def attack_map() -> dict:
    """Mapeamento checagem → técnicas MITRE ATT&CK (data/attack.json, conferido na base STIX oficial)."""
    from importlib import resources
    return json.loads(resources.files("cspm_aws.data").joinpath("attack.json").read_text(encoding="utf-8"))


def _finding(check, inv, region, status, resource, detail) -> Finding:
    m = check.meta
    return Finding(check_id=m.id, status=status, severity=m.severity, service=m.service, title=m.title,
                   account_id=inv["account_id"], region=region, resource_id=str(resource), detail=detail,
                   risk=m.risk, remediation=m.remediation, compliance=dict(m.compliance),
                   attack=list(attack_map()["checks"].get(m.id, [])))


def regions_in_use(inv: dict) -> list:
    """Regiões com algum recurso criado na conta (fora o que a AWS cria por padrão em toda região).

    Conta como uso: instância EC2, VPC não padrão, security group não padrão, banco RDS,
    chave KMS do cliente, bucket S3 na região, trail do CloudTrail, detector do GuardDuty
    ou recorder do Config.
    """
    used = set()
    for b in (inv.get("global", {}).get("s3") or {}).get("buckets", []) or []:
        if b.get("region"):
            used.add(b["region"])
    for region, data in inv.get("regional", {}).items():
        ec2 = data.get("ec2") or {}
        if (ec2.get("instances")
                or any(not v.get("default") for v in ec2.get("vpcs") or [])
                or any(sg.get("name") != "default" for sg in ec2.get("security_groups") or [])
                or (data.get("rds") or {}).get("instances")
                or (data.get("kms") or {}).get("customer_keys")
                or (data.get("guardduty") or {}).get("detectors")
                or (data.get("config") or {}).get("recorders")):
            used.add(region)
        for t in (data.get("cloudtrail") or {}).get("trails", []) or []:
            if t.get("home_region"):
                used.add(t["home_region"])
    return [r for r in inv.get("regions", []) if r in used]


def run_checks(inv: dict, check_ids: set | None = None, services: set | None = None,
               regions: list | None = None) -> list:
    checks = [c for c in load_all().values()
              if (check_ids is None or c.meta.id in check_ids)
              and (services is None or set(c.meta.requires) & services)]
    findings = []
    for chk in checks:
        targets = ["global"] if chk.meta.scope == "global" else (regions if regions is not None else inv["regions"])
        for region in targets:
            miss = _missing(inv, chk, region)
            if miss:
                findings.append(_finding(chk, inv, region, Status.ERROR, "account",
                                         f"dados não coletados: {', '.join(miss)}"))
                continue
            try:
                for status, resource, detail in chk.fn(Ctx(inv, region)):
                    findings.append(_finding(chk, inv, region, status, resource, detail))
            except Exception as e:  # noqa: BLE001
                findings.append(_finding(chk, inv, region, Status.ERROR, "account", _error_text(e)))
    findings.sort(key=lambda f: (f.status != Status.FAIL, f.severity.rank, f.service, f.check_id, f.resource_id))
    return findings


def apply_allowlist(findings: list, rules: list) -> list:
    """Marca como MUTED os FAILs aceitos. Regras: check_id, resource, region (curingas) e reason."""
    for f in findings:
        if f.status != Status.FAIL:
            continue
        for r in rules:
            if (fnmatch.fnmatch(f.check_id, r.get("check_id", "*"))
                    and fnmatch.fnmatch(f.resource_id, r.get("resource", "*"))
                    and fnmatch.fnmatch(f.region, r.get("region", "*"))
                    and fnmatch.fnmatch(f.account_id, str(r.get("account_id", "*")))):
                f.status = Status.MUTED
                f.muted_reason = r.get("reason", "")
                break
    return findings


def load_allowlist(path: str) -> list:
    with open(path, encoding="utf-8") as fh:
        rules = json.load(fh)
    if not isinstance(rules, list) or not all("reason" in r for r in rules):
        raise ValueError("allowlist deve ser uma lista de regras, cada uma com 'reason'")
    return rules


def scan_inventory(inv: dict, allowlist: list | None = None, check_ids=None, services=None,
                   only_used_regions: bool = False, home_region: str = "us-east-1") -> ScanResult:
    """Avalia o inventário. only_used_regions: checagens regionais só onde há recursos
    (a região principal entra sempre, para a conta vazia ainda ter avaliação regional)."""
    started = _now()
    regions, skipped = inv["regions"], []
    if only_used_regions:
        used = set(regions_in_use(inv))
        if home_region in inv["regions"]:
            used.add(home_region)
        if not used and inv["regions"]:
            used.add(inv["regions"][0])
        regions = [r for r in inv["regions"] if r in used]
        skipped = [r for r in inv["regions"] if r not in used]
    findings = run_checks(inv, check_ids, services, regions)
    if allowlist:
        apply_allowlist(findings, allowlist)
    return ScanResult(account_id=inv["account_id"], regions=regions, started_at=inv.get("collected_at", started),
                      finished_at=_now(), findings=findings, collection_errors=inv.get("errors", []),
                      skipped_regions=skipped, home_region=home_region if only_used_regions else None)
