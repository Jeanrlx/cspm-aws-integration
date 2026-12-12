"""Checagens de KMS, AWS Config, IAM Access Analyzer e GuardDuty."""

from __future__ import annotations

from . import check, err, fail, ok, ref


@check(id="kms_key_rotation", service="KMS", severity="medium", requires=("kms",),
       title="Rotação automática das chaves KMS do cliente",
       risk="Chave sem rotação aumenta o volume de dados protegido por um único material de chave.",
       remediation="Ativar a rotação automática da chave.",
       compliance=ref("3.6", "KMS.4"))
def key_rotation(ctx):
    for k in ctx.r["kms"]["customer_keys"]:
        if isinstance(k["rotation"], dict):
            yield err(k["id"], k["rotation"]["_error"])
        else:
            yield (ok if k["rotation"] else fail)(k["id"], "")


@check(id="config_recorder_enabled", service="Config", severity="medium", requires=("config",),
       title="AWS Config gravando todos os recursos",
       risk="Sem o Config, não há histórico de mudanças de configuração para auditoria e investigação.",
       remediation="Ativar o configuration recorder com todos os tipos de recurso.",
       compliance=ref("3.3", "Config.1"))
def config_on(ctx):
    recs = ctx.r["config"]["recorders"]
    good = [r for r in recs if r["recording"] and r["all_supported"]]
    yield (ok if good else fail)("account", "gravando" if good else "sem recorder ativo cobrindo tudo")


@check(id="iam_access_analyzer_enabled", service="IAM", severity="low", requires=("accessanalyzer",),
       title="IAM Access Analyzer ativo",
       risk="Sem o analyzer, compartilhamentos com contas externas passam despercebidos.",
       remediation="Criar um analyzer de acesso externo (conta ou organização) na região.",
       compliance=ref("1.19", "IAM.28"))
def analyzer(ctx):
    active = [a for a in ctx.r["accessanalyzer"]["analyzers"] if a["status"] == "ACTIVE"]
    yield (ok if active else fail)("account", active[0]["name"] if active else "nenhum analyzer ativo")


@check(id="guardduty_enabled", service="GuardDuty", severity="medium", requires=("guardduty",),
       title="GuardDuty ativo",
       risk="Sem detecção gerenciada, atividade maliciosa (credencial roubada, mineração) não gera alerta.",
       remediation="Ativar o GuardDuty em todas as regiões, de preferência pela organização.")
def guardduty(ctx):
    on = [d for d in ctx.r["guardduty"]["detectors"] if d["status"] == "ENABLED"]
    note = " (serviço nunca ativado na conta)" if ctx.r["guardduty"].get("subscription_required") else ""
    yield (ok if on else fail)("account", "ativo" if on else "desativado" + note)
