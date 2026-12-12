"""Checagens de S3."""

from __future__ import annotations

from . import check, err, fail, ok, ref
from ._policy import as_list, is_public_allow, statements

PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
PUBLIC_GROUPS = ("http://acs.amazonaws.com/groups/global/AllUsers",
                 "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")


def _full(pab) -> bool:
    return isinstance(pab, dict) and "_error" not in pab and all(pab.get(k) for k in PAB_KEYS)


def _err(v):
    return isinstance(v, dict) and "_error" in v


@check(id="s3_account_public_access_block", service="S3", severity="high", scope="global", requires=("s3",),
       title="Block Public Access ativo na conta",
       risk="Sem o bloqueio na conta, qualquer bucket novo pode ser exposto por engano.",
       remediation="Ativar as quatro opções de Block Public Access nas configurações da conta.",
       compliance=ref("2.1.4", "S3.1"))
def account_pab(ctx):
    pab = ctx.g["s3"]["account_public_access_block"]
    if _err(pab):
        yield err("account", pab["_error"])
    else:
        yield (ok if _full(pab) else fail)("account", "completo" if _full(pab) else "ausente ou parcial")


@check(id="s3_bucket_public_access_block", service="S3", severity="high", scope="global", requires=("s3",),
       title="Buckets com acesso público bloqueado",
       risk="Bucket sem bloqueio pode ser aberto por política ou ACL e vazar dados.",
       remediation="Ativar Block Public Access no bucket (ou na conta inteira).",
       compliance=ref("2.1.4", "S3.8"))
def bucket_pab(ctx):
    account = _full(ctx.g["s3"]["account_public_access_block"])
    for b in ctx.g["s3"]["buckets"]:
        if account or _full(b["public_access_block"]):
            yield ok(b["name"], "bloqueado pela conta" if account else "bloqueado no bucket")
        elif _err(b["public_access_block"]):
            yield err(b["name"], b["public_access_block"]["_error"])
        else:
            yield fail(b["name"], "bloqueio ausente ou parcial")


@check(id="s3_bucket_policy_not_public", service="S3", severity="critical", scope="global", requires=("s3",),
       title="Bucket policy não libera acesso a qualquer pessoa",
       risk="Allow para Principal '*' sem condição expõe o conteúdo do bucket na internet.",
       remediation="Remover o statement público ou restringir com Principal e Condition.")
def bucket_policy_public(ctx):
    for b in ctx.g["s3"]["buckets"]:
        pol = b["policy"]
        if _err(pol):
            yield err(b["name"], pol["_error"])
        elif pol is not None:
            public = any(is_public_allow(st) for st in statements(pol))
            yield (fail if public else ok)(b["name"], "statement público na policy" if public else "")


@check(id="s3_bucket_no_public_acl", service="S3", severity="high", scope="global", requires=("s3",),
       title="Bucket sem ACL pública",
       risk="ACL para AllUsers ou AuthenticatedUsers abre o bucket para qualquer pessoa ou conta AWS.",
       remediation="Remover as permissões públicas da ACL e desativar ACLs (Object Ownership: Bucket owner enforced).")
def bucket_acl(ctx):
    for b in ctx.g["s3"]["buckets"]:
        if _err(b["acl_grants"]):
            yield err(b["name"], b["acl_grants"]["_error"])
            continue
        public = [g for g in b["acl_grants"] if g.get("Grantee", {}).get("URI") in PUBLIC_GROUPS]
        yield (fail if public else ok)(b["name"], f"{len(public)} permissão(ões) pública(s)" if public else "")


def _denies_http(pol) -> bool:
    for st in statements(pol):
        if st.get("Effect") != "Deny":
            continue
        for op, body in (st.get("Condition") or {}).items():
            if op.lower().startswith("bool") and isinstance(body, dict):
                for k, v in body.items():
                    if k.lower() == "aws:securetransport" and str(as_list(v)[0]).lower() == "false":
                        return True
    return False


@check(id="s3_bucket_secure_transport", service="S3", severity="medium", scope="global", requires=("s3",),
       title="Bucket exige HTTPS",
       risk="Sem negar HTTP, dados podem trafegar sem criptografia.",
       remediation="Adicionar statement Deny com Condition aws:SecureTransport = false.",
       compliance=ref("2.1.1", "S3.5"))
def secure_transport(ctx):
    for b in ctx.g["s3"]["buckets"]:
        if _err(b["policy"]):
            yield err(b["name"], b["policy"]["_error"])
        else:
            good = b["policy"] is not None and _denies_http(b["policy"])
            yield (ok if good else fail)(b["name"], "" if good else "policy não nega HTTP")


@check(id="s3_bucket_versioning", service="S3", severity="low", scope="global", requires=("s3",),
       title="Versionamento ativo",
       risk="Sem versionamento, objeto apagado ou sobrescrito (ex.: ransomware) não volta.",
       remediation="Ativar versionamento e, se possível, regras de ciclo de vida.")
def versioning(ctx):
    for b in ctx.g["s3"]["buckets"]:
        if _err(b["versioning"]):
            yield err(b["name"], b["versioning"]["_error"])
        else:
            yield (ok if b["versioning"] == "Enabled" else fail)(b["name"], b["versioning"])


@check(id="s3_bucket_access_logging", service="S3", severity="low", scope="global", requires=("s3",),
       title="Logs de acesso ao bucket ativos",
       risk="Sem logs, não dá para investigar quem leu ou alterou objetos.",
       remediation="Ativar server access logging para um bucket de logs separado.")
def access_logging(ctx):
    for b in ctx.g["s3"]["buckets"]:
        if _err(b["logging"]):
            yield err(b["name"], b["logging"]["_error"])
        else:
            yield (ok if b["logging"] else fail)(b["name"], "")
