"""Gerência dos perfis do AWS CLI pelo painel: listar, testar, adicionar e remover.

Os perfis continuam nos arquivos do próprio AWS CLI (~/.aws/config e ~/.aws/credentials),
para que o terminal e o painel enxerguem a mesma coisa. Segredos nunca são devolvidos,
registrados em log nem guardados em outro lugar. Antes de alterar um arquivo, uma cópia
fica em <arquivo>.cspm-bak.
"""
from __future__ import annotations

import configparser
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
KEY_ID_RE = re.compile(r"^(AKIA|ASIA)[A-Z0-9]{16}$")
SECRET_RE = re.compile(r"^[A-Za-z0-9/+=]{40}$")
REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")


def config_path() -> Path:
    return Path(os.environ.get("AWS_CONFIG_FILE") or Path.home() / ".aws" / "config")


def credentials_path() -> Path:
    return Path(os.environ.get("AWS_SHARED_CREDENTIALS_FILE") or Path.home() / ".aws" / "credentials")


def _read(path: Path) -> configparser.RawConfigParser:
    cp = configparser.RawConfigParser()
    if path.exists():
        cp.read(path, encoding="utf-8")
    return cp


def _write(path: Path, cp: configparser.RawConfigParser):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        shutil.copy2(path, path.with_name(path.name + ".cspm-bak"))
    tmp = path.with_name(path.name + ".cspm-tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        cp.write(f)
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _cfg_section(name: str) -> str:
    return "default" if name == "default" else f"profile {name}"


def list_profiles() -> list:
    """Perfis dos dois arquivos, com o tipo de credencial. Nada de segredo sai daqui."""
    cfg, cred = _read(config_path()), _read(credentials_path())
    names = set(cred.sections())
    for s in cfg.sections():
        if s == "default":
            names.add("default")
        elif s.startswith("profile "):
            names.add(s[len("profile "):].strip())
    out = []
    for n in sorted(names):
        c = dict(cfg.items(_cfg_section(n))) if cfg.has_section(_cfg_section(n)) else {}
        k = dict(cred.items(n)) if cred.has_section(n) else {}
        if "aws_access_key_id" in k or "aws_access_key_id" in c:
            kind = "chave de acesso"
        elif "login_session" in c:
            kind = "aws login"
        elif "sso_session" in c or "sso_start_url" in c:
            kind = "SSO"
        elif "role_arn" in c:
            kind = "role (AssumeRole)"
        elif "credential_process" in c:
            kind = "processo externo"
        else:
            kind = "sem credencial"
        out.append({"name": n, "kind": kind, "region": c.get("region") or k.get("region") or ""})
    return out


def test_profile(name: str) -> dict:
    """Quem a AWS diz que é este perfil (sts:GetCallerIdentity, que não exige permissão)."""
    import boto3
    from .server import friendly_error
    try:
        ident = boto3.Session(profile_name=name).client("sts").get_caller_identity()
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": friendly_error(e, name)}
    arn = ident["Arn"]
    who = arn.split(":", 5)[-1]
    res = {"ok": True, "account_id": ident["Account"], "identity": who}
    if who == "root":
        res["warning"] = ("Este perfil usa a conta root. Para análises, use um usuário IAM só de leitura "
                          "(política SecurityAudit ou config/iam_policy_cspm_readonly.json).")
    return res


def add_key_profile(name: str, key_id: str, secret: str, region: str) -> dict:
    """Valida a chave na AWS antes de gravar. Recusa chave do root."""
    import boto3
    from .server import friendly_error
    name, key_id, secret, region = (name or "").strip(), (key_id or "").strip(), (secret or "").strip(), \
        (region or "").strip()
    if not NAME_RE.match(name):
        raise ValueError("Nome inválido: use letras, números, ponto, hífen ou sublinhado (até 64).")
    if any(p["name"] == name for p in list_profiles()):
        raise ValueError(f"Já existe um perfil chamado {name}.")
    if not KEY_ID_RE.match(key_id):
        raise ValueError("Access Key ID inválido (começa com AKIA e tem 20 caracteres).")
    if not SECRET_RE.match(secret):
        raise ValueError("Secret Access Key inválida (40 caracteres).")
    if not REGION_RE.match(region):
        raise ValueError("Região inválida (ex.: us-east-1).")
    try:
        ident = boto3.Session(aws_access_key_id=key_id, aws_secret_access_key=secret,
                              region_name=region).client("sts").get_caller_identity()
    except Exception as e:  # noqa: BLE001
        raise ValueError(friendly_error(e, name)) from None
    if ident["Arn"].endswith(":root"):
        raise ValueError("Essa chave é do usuário root. Por segurança, o app não grava chave do root: "
                         "crie um usuário IAM só de leitura e use a chave dele.")
    cred = _read(credentials_path())
    cred.add_section(name)
    cred.set(name, "aws_access_key_id", key_id)
    cred.set(name, "aws_secret_access_key", secret)
    _write(credentials_path(), cred)
    cfg = _read(config_path())
    sec = _cfg_section(name)
    if not cfg.has_section(sec):
        cfg.add_section(sec)
    cfg.set(sec, "region", region)
    _write(config_path(), cfg)
    return {"ok": True, "account_id": ident["Account"], "identity": ident["Arn"].split(":", 5)[-1]}


def remove_profile(name: str) -> dict:
    if not NAME_RE.match(name or ""):
        raise ValueError("perfil inválido")
    if not any(p["name"] == name for p in list_profiles()):
        raise ValueError(f"O perfil {name} não existe.")
    if next(p for p in list_profiles() if p["name"] == name)["kind"] == "aws login":
        aws = shutil.which("aws")
        if aws:   # apaga também a sessão em cache; se falhar, o bloco é removido do mesmo jeito
            subprocess.run([aws, "logout", "--profile", name], capture_output=True, timeout=30,
                           stdin=subprocess.DEVNULL, **_no_window())
    for path, sec in ((credentials_path(), name), (config_path(), _cfg_section(name))):
        cp = _read(path)
        if cp.has_section(sec):
            cp.remove_section(sec)
            _write(path, cp)
    return {"ok": True}


def _no_window() -> dict:
    return {"creationflags": 0x08000000} if sys.platform == "win32" else {}   # CREATE_NO_WINDOW


class LoginJob:
    """Roda `aws login` em segundo plano: abre o login da AWS no navegador padrão."""

    def __init__(self):
        self.lock = threading.Lock()
        self.state = {"state": "idle"}

    def status(self) -> dict:
        with self.lock:
            return dict(self.state)

    def start(self, name: str, region: str):
        name, region = (name or "").strip(), (region or "").strip()
        if not NAME_RE.match(name):
            raise ValueError("Nome inválido: use letras, números, ponto, hífen ou sublinhado (até 64).")
        if not REGION_RE.match(region):
            raise ValueError("Região inválida (ex.: us-east-1).")
        existing = next((p for p in list_profiles() if p["name"] == name), None)
        if existing and existing["kind"] not in ("aws login", "sem credencial"):
            raise ValueError(f"Já existe um perfil {name} de outro tipo ({existing['kind']}).")
        aws = shutil.which("aws")
        if not aws:
            raise ValueError("O AWS CLI não está instalado neste computador. Instale-o ou use a chave de acesso.")
        with self.lock:
            if self.state.get("state") == "running":
                raise RuntimeError("Já existe um login em andamento.")
            self.state = {"state": "running", "profile": name, "started": time.time()}
        cfg = _read(config_path())     # região gravada antes: o aws login não pergunta nada
        sec = _cfg_section(name)
        if not cfg.has_section(sec):
            cfg.add_section(sec)
        cfg.set(sec, "region", region)
        _write(config_path(), cfg)
        threading.Thread(target=self._run, args=(aws, name), daemon=True).start()

    def _run(self, aws: str, name: str):
        try:
            p = subprocess.run([aws, "login", "--profile", name], capture_output=True, text=True,
                               timeout=300, stdin=subprocess.DEVNULL, **_no_window())
            if p.returncode != 0:
                msg = (p.stderr or p.stdout or "").strip().splitlines()
                raise RuntimeError(msg[-1] if msg else f"aws login terminou com código {p.returncode}")
            res = test_profile(name)
            if not res.get("ok"):
                raise RuntimeError(res.get("error"))
            if res["identity"] == "root":
                remove_profile(name)
                raise RuntimeError("O login foi feito com a conta root (o navegador já estava logado nela). "
                                   "A sessão foi descartada. Saia do root no navegador, ou use uma janela "
                                   "anônima, e entre com um usuário IAM.")
            with self.lock:
                self.state = {"state": "done", "profile": name, "identity": res["identity"]}
        except subprocess.TimeoutExpired:
            with self.lock:
                self.state = {"state": "error", "profile": name, "error": "O login não foi concluído em 5 minutos."}
        except Exception as e:  # noqa: BLE001
            with self.lock:
                self.state = {"state": "error", "profile": name, "error": str(e)}
