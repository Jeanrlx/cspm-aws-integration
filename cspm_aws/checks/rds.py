"""Checagens de RDS."""

from __future__ import annotations

from . import check, fail, ok, ref


def _dbs(ctx):
    return ctx.r["rds"]["instances"]


@check(id="rds_not_public", service="RDS", severity="critical", requires=("rds",),
       title="Bancos RDS não acessíveis publicamente",
       risk="Banco com endpoint público fica a uma senha fraca de distância da internet.",
       remediation="Desativar PubliclyAccessible e manter o banco em subnets privadas.",
       compliance=ref("2.2.3", "RDS.2"))
def public(ctx):
    for d in _dbs(ctx):
        yield (fail if d["public"] else ok)(d["id"], d["engine"] or "")


@check(id="rds_encrypted", service="RDS", severity="high", requires=("rds",),
       title="Bancos RDS criptografados em repouso",
       risk="Disco e snapshots sem criptografia expõem os dados se forem copiados.",
       remediation="Criar snapshot criptografado e restaurar a partir dele.",
       compliance=ref("2.2.1", "RDS.3"))
def encrypted(ctx):
    for d in _dbs(ctx):
        yield (ok if d["encrypted"] else fail)(d["id"], "")


@check(id="rds_backup_enabled", service="RDS", severity="medium", requires=("rds",),
       title="Backups automáticos ativos",
       risk="Sem backup, perda de dados ou ransomware não têm volta.",
       remediation="Definir retenção de backup (ex.: 7 dias ou mais).")
def backup(ctx):
    for d in _dbs(ctx):
        yield (ok if d["backup_retention"] > 0 else fail)(d["id"], f"retenção: {d['backup_retention']} dia(s)")


@check(id="rds_auto_minor_upgrade", service="RDS", severity="low", requires=("rds",),
       title="Atualização automática de versão menor",
       risk="Sem atualização, correções de segurança do motor do banco demoram a chegar.",
       remediation="Ativar AutoMinorVersionUpgrade.",
       compliance=ref("2.2.2", "RDS.13"))
def minor(ctx):
    for d in _dbs(ctx):
        yield (ok if d["auto_minor_upgrade"] else fail)(d["id"], "")


@check(id="rds_multi_az", service="RDS", severity="low", requires=("rds",),
       title="Bancos RDS com Multi-AZ",
       risk="Uma falha de zona derruba o banco (disponibilidade).",
       remediation="Ativar Multi-AZ nos bancos de produção.",
       compliance=ref("2.2.4", "RDS.5"))
def multi_az(ctx):
    for d in _dbs(ctx):
        yield (ok if d["multi_az"] else fail)(d["id"], "")
