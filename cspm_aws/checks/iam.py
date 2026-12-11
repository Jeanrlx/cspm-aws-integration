"""Checagens de IAM."""

from __future__ import annotations

from . import as_utc, check, err, fail, ok, ref
from ._policy import (account_of, condition_keys, grants_full_admin, is_public_allow,
                      principals_aws, statements)

KEY_MAX_AGE = 90
UNUSED_DAYS = 45
ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def _rows(ctx):
    return [r for r in ctx.g["iam"]["credential_report"] if r.get("user") != "<root_account>"]


def _days(ctx, value):
    d = as_utc(value)
    return None if d is None else (ctx.now - d).days


@check(id="iam_root_mfa_enabled", service="IAM", severity="critical", scope="global", requires=("iam",),
       title="Usuário root com MFA",
       risk="O root tem acesso irrestrito; sem MFA, só a senha protege a conta.",
       remediation="Ativar MFA no root, de preferência com chave física.",
       compliance=ref("1.4", "IAM.9"))
def root_mfa(ctx):
    on = ctx.g["iam"]["summary"].get("AccountMFAEnabled") == 1
    yield (ok if on else fail)("root", "MFA ativo" if on else "MFA desativado")


@check(id="iam_root_no_access_keys", service="IAM", severity="critical", scope="global", requires=("iam",),
       title="Usuário root sem access keys",
       risk="Uma chave do root vazada dá controle total e não pode ser limitada por política.",
       remediation="Apagar as access keys do root e usar roles ou usuários com menor privilégio.",
       compliance=ref("1.3", "IAM.4"))
def root_keys(ctx):
    has = ctx.g["iam"]["summary"].get("AccountAccessKeysPresent", 0) > 0
    yield (fail if has else ok)("root", "root tem access key" if has else "sem access keys")


@check(id="iam_user_console_mfa", service="IAM", severity="high", scope="global", requires=("iam",),
       title="Usuários com acesso ao console usam MFA",
       risk="Senha vazada ou fraca basta para entrar no console.",
       remediation="Exigir MFA para todo usuário com senha de console.",
       compliance=ref("1.9", "IAM.5"))
def user_mfa(ctx):
    for r in _rows(ctx):
        if r.get("password_enabled") == "true":
            on = r.get("mfa_active") == "true"
            yield (ok if on else fail)(f"user/{r['user']}", "MFA ativo" if on else "senha sem MFA")


@check(id="iam_access_key_rotated", service="IAM", severity="medium", scope="global", requires=("iam",),
       title=f"Access keys rotacionadas em até {KEY_MAX_AGE} dias",
       risk="Chaves antigas têm mais chance de ter vazado em código, logs ou máquinas antigas.",
       remediation="Criar nova chave, trocar onde é usada e desativar a antiga.",
       compliance=ref("1.13", "IAM.3"))
def key_rotation(ctx):
    for r in _rows(ctx):
        for n in ("1", "2"):
            if r.get(f"access_key_{n}_active") != "true":
                continue
            age = _days(ctx, r.get(f"access_key_{n}_last_rotated"))
            if age is None:
                yield err(f"user/{r['user']}", f"chave {n}: data de rotação desconhecida")
            else:
                yield (ok if age <= KEY_MAX_AGE else fail)(f"user/{r['user']}", f"chave {n} com {age} dias")


@check(id="iam_unused_credentials", service="IAM", severity="low", scope="global", requires=("iam",),
       title=f"Credenciais sem uso há mais de {UNUSED_DAYS} dias desativadas",
       risk="Credencial esquecida é alvo fácil e ninguém percebe o uso indevido.",
       remediation="Desativar senhas e chaves paradas; apagar depois de confirmar.",
       compliance=ref("1.11", "IAM.22"))
def unused(ctx):
    for r in _rows(ctx):
        stale = []
        created = _days(ctx, r.get("user_creation_time")) or 0
        if r.get("password_enabled") == "true":
            used = _days(ctx, r.get("password_last_used"))
            if (used if used is not None else created) > UNUSED_DAYS:
                stale.append("senha")
        for n in ("1", "2"):
            if r.get(f"access_key_{n}_active") == "true":
                used = _days(ctx, r.get(f"access_key_{n}_last_used_date"))
                age = _days(ctx, r.get(f"access_key_{n}_last_rotated")) or created
                if (used if used is not None else age) > UNUSED_DAYS:
                    stale.append(f"chave {n}")
        has_cred = r.get("password_enabled") == "true" or "true" in (
            r.get("access_key_1_active"), r.get("access_key_2_active"))
        if has_cred:
            yield (fail if stale else ok)(f"user/{r['user']}",
                                          "sem uso: " + ", ".join(stale) if stale else "credenciais em uso")


@check(id="iam_user_no_direct_policies", service="IAM", severity="low", scope="global", requires=("iam",),
       title="Usuários recebem permissões só por grupos",
       risk="Permissões espalhadas por usuário dificultam revisão e remoção de acesso.",
       remediation="Mover políticas para grupos e adicionar o usuário ao grupo.",
       compliance=ref("1.14", "IAM.2"))
def direct_policies(ctx):
    for u in ctx.g["iam"]["users"]:
        n = len(u["attached_policies"]) + len(u["inline_policies"])
        yield (fail if n else ok)(f"user/{u['name']}", f"{n} política(s) direto no usuário" if n else "")


@check(id="iam_user_no_administrator_access", service="IAM", severity="high", scope="global", requires=("iam",),
       title="Usuários sem AdministratorAccess",
       risk="Um usuário com acesso total vira a conta inteira se a credencial vazar.",
       remediation="Dar só as permissões necessárias; para administração, usar role assumida com MFA.")
def admin_users(ctx):
    admin_groups = {g["name"] for g in ctx.g["iam"]["groups"] if ADMIN_ARN in g["attached_policies"]}
    for u in ctx.g["iam"]["users"]:
        via = []
        if ADMIN_ARN in u["attached_policies"]:
            via.append("direto")
        via += [f"grupo {g}" for g in u["groups"] if g in admin_groups]
        yield (fail if via else ok)(f"user/{u['name']}", "AdministratorAccess via " + ", ".join(via) if via else "")


@check(id="iam_password_policy_length", service="IAM", severity="medium", scope="global", requires=("iam",),
       title="Política de senha exige 14+ caracteres",
       risk="Senhas curtas caem rápido em força bruta e password spraying.",
       remediation="Definir MinimumPasswordLength >= 14.",
       compliance=ref("1.7", "IAM.15"))
def pw_len(ctx):
    pp = ctx.g["iam"]["password_policy"]
    if pp is None:
        yield fail("account", "sem política de senha")
    elif "_error" in pp:
        yield err("account", pp["_error"])
    else:
        n = pp.get("MinimumPasswordLength", 0)
        yield (ok if n >= 14 else fail)("account", f"mínimo atual: {n}")


@check(id="iam_password_policy_reuse", service="IAM", severity="low", scope="global", requires=("iam",),
       title="Política de senha impede reuso",
       risk="Reuso deixa o usuário voltar para uma senha que já vazou.",
       remediation="Definir PasswordReusePrevention (ex.: 24).",
       compliance=ref("1.8", "IAM.16"))
def pw_reuse(ctx):
    pp = ctx.g["iam"]["password_policy"]
    if pp is None:
        yield fail("account", "sem política de senha")
    elif "_error" in pp:
        yield err("account", pp["_error"])
    else:
        n = pp.get("PasswordReusePrevention")
        yield (ok if n else fail)("account", f"lembra {n} senhas" if n else "reuso permitido")


@check(id="iam_customer_policy_no_full_admin", service="IAM", severity="high", scope="global", requires=("iam",),
       title="Políticas do cliente anexadas não concedem *:*",
       risk="Política com acesso total anula o menor privilégio de quem a recebe.",
       remediation="Reescrever a política com as ações usadas (o IAM Access Analyzer gera uma base).",
       compliance=ref(hub="IAM.1"))
def custom_admin(ctx):
    for p in ctx.g["iam"]["customer_policies"]:
        if p["attachments"]:
            bad = grants_full_admin(p["document"])
            yield (fail if bad else ok)(p["name"], f"anexada a {p['attachments']} identidade(s)")


@check(id="iam_inline_policy_no_full_admin", service="IAM", severity="high", scope="global", requires=("iam",),
       title="Políticas inline de usuário não concedem *:*",
       risk="Acesso total escondido numa política inline escapa de revisões de políticas gerenciadas.",
       remediation="Apagar a política inline e conceder permissões restritas via grupo.")
def inline_admin(ctx):
    for u in ctx.g["iam"]["users"]:
        for name, doc in u["inline_policies"].items():
            bad = grants_full_admin(doc)
            yield (fail if bad else ok)(f"user/{u['name']}", f"política {name}")


@check(id="iam_no_cloudshell_full_access", service="IAM", severity="low", scope="global", requires=("iam",),
       title="Ninguém com AWSCloudShellFullAccess",
       risk="O CloudShell permite subir e baixar arquivos, um caminho para exfiltração.",
       remediation="Remover a política e liberar o CloudShell só com permissões restritas.",
       compliance=ref("1.21", "IAM.27"))
def cloudshell(ctx):
    e = ctx.g["iam"]["cloudshell_full_access"]
    who = [f"user/{x}" for x in e["users"]] + [f"group/{x}" for x in e["groups"]] + [f"role/{x}" for x in e["roles"]]
    if not who:
        yield ok("account", "nenhuma identidade com a política")
    for w in who:
        yield fail(w, "AWSCloudShellFullAccess anexada")


@check(id="iam_support_role_exists", service="IAM", severity="low", scope="global", requires=("iam",),
       title="Existe role para incidentes com o AWS Support",
       risk="Sem um acesso definido ao Support, abrir caso durante um incidente atrasa a resposta.",
       remediation="Criar role com a política AWSSupportAccess para a equipe de resposta.",
       compliance=ref("1.16", "IAM.18"))
def support_role(ctx):
    e = ctx.g["iam"]["support_access"]
    n = len(e["users"]) + len(e["groups"]) + len(e["roles"])
    yield (ok if n else fail)("account", f"{n} identidade(s) com AWSSupportAccess")


def _roles(ctx):
    return [r for r in ctx.g["iam"]["roles"] if not r["path"].startswith("/aws-service-role/")]


@check(id="iam_role_trust_not_public", service="IAM", severity="critical", scope="global", requires=("iam",),
       title="Roles não podem ser assumidas por qualquer conta",
       risk="Trust policy com Principal '*' sem condição deixa qualquer conta AWS assumir a role.",
       remediation="Limitar o Principal às contas ou serviços esperados e adicionar condições.")
def trust_public(ctx):
    for role in _roles(ctx):
        public = any(is_public_allow(st) for st in statements(role["trust_policy"]))
        yield (fail if public else ok)(f"role/{role['name']}", "Principal '*' sem Condition" if public else "")


@check(id="iam_role_cross_account_external_id", service="IAM", severity="medium", scope="global", requires=("iam",),
       title="Acesso de outra conta exige ExternalId",
       risk="Sem sts:ExternalId, um terceiro pode ser enganado a usar o acesso dele na sua conta (confused deputy).",
       remediation="Adicionar Condition com sts:ExternalId para contas de terceiros.")
def trust_external(ctx):
    own = ctx.inventory["account_id"]
    for role in _roles(ctx):
        for st in statements(role["trust_policy"]):
            if st.get("Effect") != "Allow":
                continue
            others = {account_of(p) for p in principals_aws(st)} - {None, own}
            if others:
                has = "sts:externalid" in condition_keys(st)
                yield (ok if has else fail)(f"role/{role['name']}",
                                            f"confia em {', '.join(sorted(others))}" + ("" if has else " sem ExternalId"))
