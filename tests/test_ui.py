"""Interface local: segurança do servidor e fluxo da análise de exemplo."""

import json
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from cspm_aws.ui.server import App, make_handler


@pytest.fixture()
def ui(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    app = App(tmp_path, port)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield app, f"http://127.0.0.1:{port}"
    httpd.shutdown()
    httpd.server_close()


def call(url, method="GET", token=None, body=None, host=None):
    req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None)
    if token:
        req.add_header("X-CSPM-Token", token)
    if host:
        req.add_header("Host", host)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def test_pagina_tem_token_e_csp(ui):
    app, base = ui
    code, headers, body = call(base + "/")
    assert code == 200
    html = body.decode()
    assert app.token in html and "__NONCE__" not in html and "__TOKEN__" not in html
    assert "script-src 'nonce-" in headers["Content-Security-Policy"]


def test_api_exige_token(ui):
    _, base = ui
    assert call(base + "/api/scans")[0] == 403
    assert call(base + "/api/scans", token="errado")[0] == 403


def test_host_estranho_bloqueado(ui):
    app, base = ui
    assert call(base + "/", host="evil.example:80")[0] == 403
    assert call(base + "/api/scans", token=app.token, host="evil.example")[0] == 403


def test_validacao_de_entrada(ui):
    app, base = ui
    code, _, _ = call(base + "/api/scan", "POST", app.token, {"regions": ["us-east-1; rm -rf"]})
    assert code == 400
    code, _, _ = call(base + "/api/scan", "POST", app.token, {"profile": "nao-existe-xyz"})
    assert code == 400
    assert call(base + "/api/scans/..%2f..%2fetc", token=app.token)[0] == 400


def test_fluxo_demo_e_exportacao(ui):
    app, base = ui
    code, _, _ = call(base + "/api/scan", "POST", app.token, {"demo": True})
    assert code == 202
    for _ in range(100):
        st = json.loads(call(base + "/api/status", token=app.token)[2])
        if st["state"] != "running":
            break
        time.sleep(0.05)
    assert st["state"] == "done", st
    scans = json.loads(call(base + "/api/scans", token=app.token)[2])["scans"]
    assert len(scans) == 1 and scans[0]["demo"] is True
    sid = scans[0]["id"]
    data = json.loads(call(f"{base}/api/scans/{sid}", token=app.token)[2])
    assert data["summary"]["by_status"]["FAIL"] > 0
    for fmt, marker in (("html", b"<!DOCTYPE html"), ("csv", b"check_id"), ("json", b'"accounts"')):
        code, _, body = call(f"{base}/api/scans/{sid}/export/{fmt}", token=app.token)
        assert code == 200 and marker in body[:400]
    assert call(f"{base}/api/scans/{sid}", "DELETE", app.token)[0] == 200
    assert json.loads(call(base + "/api/scans", token=app.token)[2])["scans"] == []


def test_segunda_instancia_nao_divide_a_porta(ui):
    from cspm_aws.ui.server import _Server
    app, _ = ui
    with pytest.raises(OSError):
        _Server(("127.0.0.1", app.port), make_handler(app))


def test_botao_sair_encerra(ui):
    app, base = ui
    assert call(base + "/api/shutdown", "POST", app.token, {})[0] == 200
    assert app.stop.is_set()


def test_autoteste_do_executavel():
    from cspm_aws.desktop import self_check
    assert self_check() == 0


def test_encerra_sozinho_quando_a_pagina_fecha(tmp_path):
    from cspm_aws.ui.server import serve
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("rc", serve(tmp_path, port=18765, open_browser=False,
                                                                    idle_exit=1)), daemon=True)
    t.start()
    t.join(timeout=15)
    assert not t.is_alive() and out["rc"] == 0


def test_mensagens_de_credencial_amigaveis():
    from botocore.exceptions import ClientError, NoCredentialsError
    from cspm_aws.ui.server import friendly_error
    auth = ClientError({"Error": {"Code": "AuthFailure", "Message": "x"}}, "DescribeRegions")
    assert "recusou as credenciais do perfil default" in friendly_error(auth, "default")
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "GetAccountSummary")
    assert "não tem permissão" in friendly_error(denied, "lab")
    assert "Nenhuma credencial" in friendly_error(NoCredentialsError(), None)
    assert friendly_error(ValueError("boom"), None) == "ValueError: boom"


def test_perfil_do_aws_login(tmp_path, monkeypatch):
    """Perfil criado pelo `aws login` usa o provedor de login, que exige awscrt (botocore[crt])."""
    import boto3
    from botocore.exceptions import MissingDependencyException
    from cspm_aws.ui.server import friendly_error
    cfg = tmp_path / "config"
    cfg.write_text("[profile x]\nlogin_session = arn:aws:iam::123456789012:user/x\nregion = us-east-1\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(cfg))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "nada"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    for v in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(v, raising=False)
    with pytest.raises(Exception) as exc:
        boto3.Session(profile_name="x").client("sts").get_caller_identity()
    assert type(exc.value).__name__ != "MissingDependencyException"   # awscrt está instalado
    assert "aws login --profile x" in friendly_error(exc.value, "x")
    assert "botocore[crt]" in friendly_error(MissingDependencyException(msg="x"), "x")


def test_gerencia_de_perfis(tmp_path, monkeypatch):
    """Adicionar (validando na AWS), listar, testar e remover perfis, sem vazar segredo."""
    from moto import mock_aws
    from cspm_aws.ui import profiles as pm
    cfg, cred = tmp_path / "config", tmp_path / "credentials"
    cfg.write_text("[profile lab]\nregion = us-east-1\nlogin_session = arn:aws:iam::123456789012:user/x\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(cfg))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(cred))
    for v in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"):
        monkeypatch.delenv(v, raising=False)
    key, secret = "AKIA" + "A" * 16, "s" * 40
    with mock_aws():
        with pytest.raises(ValueError, match="Nome inválido"):
            pm.add_key_profile("a b", key, secret, "us-east-1")
        with pytest.raises(ValueError, match="Access Key ID"):
            pm.add_key_profile("novo", "xyz", secret, "us-east-1")
        with pytest.raises(ValueError, match="Já existe"):
            pm.add_key_profile("lab", key, secret, "us-east-1")
        r = pm.add_key_profile("novo", key, secret, "sa-east-1")
        assert r["ok"] and "account_id" in r and secret not in str(r)
        kinds = {p["name"]: p for p in pm.list_profiles()}
        assert kinds["novo"]["kind"] == "chave de acesso" and kinds["novo"]["region"] == "sa-east-1"
        assert kinds["lab"]["kind"] == "aws login"
        assert secret not in str(pm.list_profiles())
        assert pm.test_profile("novo")["ok"]
    assert (tmp_path / "credentials.cspm-bak").exists() or cred.exists()
    pm.remove_profile("novo")
    assert "novo" not in {p["name"] for p in pm.list_profiles()}
    assert "lab" in {p["name"] for p in pm.list_profiles()}
    with pytest.raises(ValueError, match="não existe"):
        pm.remove_profile("novo")
    with pytest.raises(ValueError, match="Região"):
        pm.LoginJob().start("x", "Lua-1")
