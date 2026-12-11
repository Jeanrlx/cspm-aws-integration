"""Checagens de CloudTrail."""

from __future__ import annotations

from . import check, err, fail, ok, ref


def _err(v):
    return isinstance(v, dict) and "_error" in v


def _mgmt_read_write(sel) -> bool:
    """Trail registra eventos de gerenciamento de leitura e escrita."""
    if _err(sel):
        return False
    for s in sel.get("basic", []):
        if s.get("IncludeManagementEvents") and s.get("ReadWriteType", "All") == "All":
            return True
    for s in sel.get("advanced", []):
        fields = {f.get("Field"): f for f in s.get("FieldSelectors", [])}
        cat = fields.get("eventCategory", {})
        if "Management" in cat.get("Equals", []) and "readOnly" not in fields:
            return True
    return False


@check(id="cloudtrail_multi_region_enabled", service="CloudTrail", severity="high", scope="global",
       requires=("cloudtrail",),
       title="Trail multi-região ativa com eventos de leitura e escrita",
       risk="Sem trail multi-região, ações em regiões não usadas (onde atacantes gostam de agir) ficam sem registro.",
       remediation="Criar trail multi-região com eventos de gerenciamento Read/Write e logging ligado.",
       compliance=ref("3.1", "CloudTrail.1"))
def multi_region(ctx):
    regions = list(ctx.all_regions("cloudtrail"))
    if not regions:
        yield err("account", "CloudTrail não foi coletado em nenhuma região")
        return
    good = [t["name"] for _, d in regions for t in d["trails"]
            if t["multi_region"] and t["is_logging"] is True and _mgmt_read_write(t["event_selectors"])]
    yield (ok if good else fail)("account", f"trail(s): {', '.join(good)}" if good else "nenhuma trail atende")


def _trails(ctx):
    return ctx.r["cloudtrail"]["trails"]


@check(id="cloudtrail_logging_active", service="CloudTrail", severity="high", requires=("cloudtrail",),
       title="Trails estão registrando",
       risk="Trail parada pode ser sinal de evasão de defesa (StopLogging) e deixa a conta sem evidência.",
       remediation="Religar o logging (StartLogging) e investigar quem parou.")
def logging_active(ctx):
    for t in _trails(ctx):
        if _err(t["is_logging"]):
            yield err(t["name"], t["is_logging"]["_error"])
        else:
            yield (ok if t["is_logging"] else fail)(t["name"], "" if t["is_logging"] else "logging parado")


@check(id="cloudtrail_log_validation", service="CloudTrail", severity="medium", requires=("cloudtrail",),
       title="Validação de integridade dos logs ativa",
       risk="Sem validação, não dá para provar que os logs não foram alterados depois.",
       remediation="Ativar log file validation na trail.",
       compliance=ref("3.2", "CloudTrail.4"))
def validation(ctx):
    for t in _trails(ctx):
        yield (ok if t["log_validation"] else fail)(t["name"], "")


@check(id="cloudtrail_kms_encryption", service="CloudTrail", severity="medium", requires=("cloudtrail",),
       title="Logs do CloudTrail criptografados com KMS",
       risk="Com KMS, ler os logs exige permissão na chave, além do acesso ao bucket.",
       remediation="Configurar uma chave KMS (SSE-KMS) na trail.",
       compliance=ref("3.5", "CloudTrail.2"))
def kms(ctx):
    for t in _trails(ctx):
        yield (ok if t["kms_key_id"] else fail)(t["name"], "")


@check(id="cloudtrail_bucket_access_logging", service="CloudTrail", severity="low",
       requires=("cloudtrail", "s3"),
       title="Bucket da trail com logs de acesso",
       risk="Sem logs de acesso, não dá para saber quem leu ou apagou os próprios logs de auditoria.",
       remediation="Ativar server access logging no bucket que recebe o CloudTrail.",
       compliance=ref("3.4", "CloudTrail.7"))
def bucket_logging(ctx):
    buckets = {b["name"]: b for b in ctx.g.get("s3", {}).get("buckets", [])}
    for t in _trails(ctx):
        b = buckets.get(t["s3_bucket"])
        if b is None:
            yield err(t["name"], f"bucket {t['s3_bucket']} não está nesta conta; verificar na conta de logs")
        elif _err(b["logging"]):
            yield err(t["name"], b["logging"]["_error"])
        else:
            yield (ok if b["logging"] else fail)(t["name"], f"bucket {b['name']}")
