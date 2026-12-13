"""Servidor da interface local.

Segurança:
- escuta só em 127.0.0.1;
- confere o cabeçalho Host (bloqueia DNS rebinding);
- toda chamada /api exige o cabeçalho X-CSPM-Token, gerado a cada execução e
  entregue só na página (bloqueia CSRF de outros sites);
- valida perfil, regiões e IDs de análise; a página tem CSP com nonce.
"""

from __future__ import annotations

import io
import json
import logging
import os
import re
import secrets
import sys
import threading
import webbrowser
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path

from .. import __version__
from ..engine import build_inventory, scan_inventory
from ..models import ScanResult
from ..reporters import merged_summary, to_json, write_csv, write_html

REGION_RE = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")
SCAN_ID_RE = re.compile(r"^[0-9TZ]{15,16}-[0-9a-z]{1,12}$")


class App:
    def __init__(self, data_dir: Path, port: int):
        self.data_dir = Path(data_dir)
        (self.data_dir / "scans").mkdir(parents=True, exist_ok=True)
        self.port = port
        self.token = secrets.token_urlsafe(32)
        self.lock = threading.Lock()
        self.job = {"state": "idle", "done": 0, "total": 0, "step": "", "error": None, "scan_id": None}
        self.last_seen = None          # última chamada da página (para encerrar sozinho)
        self.stop = threading.Event()  # pedido de saída (botão "Sair")
        from .profiles import LoginJob
        self.login_job = LoginJob()

    # ── armazenamento ──
    def _path(self, scan_id: str) -> Path:
        if not SCAN_ID_RE.match(scan_id):
            raise ValueError("id inválido")
        return self.data_dir / "scans" / f"{scan_id}.json"

    def list_scans(self) -> list:
        out = []
        for p in sorted((self.data_dir / "scans").glob("*.json"), reverse=True):
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            acc = d["accounts"][0] if d.get("accounts") else {}
            out.append({"id": p.stem, "demo": d.get("demo", False), "profile": d.get("profile"),
                        "account_id": acc.get("account_id"), "started_at": acc.get("started_at"),
                        "regions": len(acc.get("regions", [])), "skipped": len(acc.get("skipped_regions", [])),
                        "summary": d["summary"]})
        return out

    def load(self, scan_id: str) -> dict:
        return json.loads(self._path(scan_id).read_text(encoding="utf-8"))

    def delete(self, scan_id: str):
        self._path(scan_id).unlink(missing_ok=True)

    def _save(self, results: list, demo: bool, profile: str | None) -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        scan_id = f"{stamp}-{'demo' if demo else results[0].account_id}"
        data = to_json(results)
        data.update({"demo": demo, "profile": profile})
        self._path(scan_id).write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return scan_id

    # ── análise em segundo plano ──
    def start_scan(self, profile: str | None, regions, demo: bool, only_used: bool = False):
        with self.lock:
            if self.job["state"] == "running":
                raise RuntimeError("já existe uma análise em andamento")
            self.job = {"state": "running", "done": 0, "total": 0, "step": "iniciando", "error": None,
                        "scan_id": None}
        threading.Thread(target=self._run, args=(profile, regions, demo, only_used), daemon=True).start()

    def _progress(self, done, total, step):
        with self.lock:
            self.job.update(done=done, total=total, step=step)

    def _run(self, profile, regions, demo, only_used=False):
        try:
            if demo:
                inv = json.loads(resources.files("cspm_aws.data").joinpath("demo_inventory.json")
                                 .read_text(encoding="utf-8"))
                self._progress(1, 1, "conta de exemplo")
            else:
                from ..session import AwsSession
                s = AwsSession(profile=profile)
                self._progress(0, 0, "descobrindo regiões")
                regs = s.enabled_regions() if regions == "all" else regions
                inv = build_inventory(s, regs, progress=self._progress)
            home = "us-east-1" if demo else (_profile_region(profile) or s.default_region)
            scan_id = self._save([scan_inventory(inv, only_used_regions=only_used, home_region=home)], demo, profile)
            with self.lock:
                self.job.update(state="done", scan_id=scan_id, step="concluído")
        except Exception as e:  # noqa: BLE001 - erro vai para a tela
            with self.lock:
                self.job.update(state="error", error=friendly_error(e, profile))

    def export(self, scan_id: str, fmt: str) -> tuple:
        data = self.load(scan_id)
        results = [ScanResult.from_dict(a) for a in data["accounts"]]
        if fmt == "json":
            return json.dumps(data, indent=2, ensure_ascii=False).encode(), "application/json"
        tmp = self.data_dir / f".export-{secrets.token_hex(4)}.{fmt}"
        try:
            if fmt == "csv":
                write_csv(results, tmp)
                ctype = "text/csv"
            elif fmt == "html":
                write_html(results, tmp, demo=data.get("demo", False))
                ctype = "text/html"
            else:
                raise ValueError("formato inválido")
            return tmp.read_bytes(), ctype
        finally:
            tmp.unlink(missing_ok=True)


AUTH_CODES = {"AuthFailure", "InvalidClientTokenId", "SignatureDoesNotMatch", "UnrecognizedClientException",
              "ExpiredToken", "ExpiredTokenException", "RequestExpired", "AccessDenied", "AccessDeniedException",
              "UnauthorizedOperation"}


def friendly_error(e: Exception, profile: str | None) -> str:
    """Traduz os erros mais comuns de credencial para algo acionável; o resto vai como veio."""
    name = f"perfil {profile}" if profile else "credencial padrão"
    code = getattr(e, "response", {}).get("Error", {}).get("Code", "") if hasattr(e, "response") else ""
    kind = type(e).__name__
    if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}:
        return (f"O {name} não tem permissão para esta leitura ({code}). "
                "Anexe ao usuário a política de config/iam_policy_cspm_readonly.json ou a SecurityAudit.")
    if code in AUTH_CODES:
        return (f"A AWS recusou as credenciais do {name} ({code}): as chaves estão inválidas, foram "
                "desativadas ou a conta foi encerrada. Escolha outro perfil ou reconfigure com "
                f"aws configure --profile {profile or 'nome'}.")
    if kind in {"NoCredentialsError", "PartialCredentialsError"}:
        return f"Nenhuma credencial encontrada para o {name}. Configure com aws configure --profile nome."
    if kind == "ProfileNotFound":
        return f"O {name} não existe no AWS CLI."
    if kind in {"SSOTokenLoadError", "UnauthorizedSSOTokenError", "TokenRetrievalError"}:
        return f"A sessão SSO do {name} expirou. Rode aws sso login --profile {profile or 'nome'}."
    if kind == "MissingDependencyException":
        return (f"O {name} usa um tipo de login que precisa de um componente extra (botocore[crt]). "
                "Atualize o aplicativo para a versão mais recente ou, pelo código, rode pip install \"botocore[crt]\".")
    if kind in {"LoginRefreshRequired", "LoginTokenLoadError"}:
        return (f"A sessão do aws login do {name} expirou ou não existe. "
                f"Rode aws login --profile {profile or 'nome'} e tente de novo.")
    if kind == "LoginInsufficientPermissions":
        return f"O usuário do {name} não tem permissão para usar o aws login (signin:AuthorizeOAuth2Access)."
    if kind in {"EndpointConnectionError", "ConnectTimeoutError"}:
        return "Sem conexão com a AWS. Confira a internet ou o proxy."
    return f"{kind}: {e}"


def _profile_region(profile):
    """Região configurada no perfil do AWS CLI (vira a região principal da análise)."""
    import boto3
    try:
        return boto3.Session(profile_name=profile).region_name
    except Exception:  # noqa: BLE001
        return None


def profiles() -> list:
    import boto3
    try:
        return sorted(boto3.Session().available_profiles)
    except Exception:  # noqa: BLE001
        return []


def make_handler(app: App):
    page = resources.files("cspm_aws.ui").joinpath("app.html").read_text(encoding="utf-8")
    allowed_hosts = {f"127.0.0.1:{app.port}", f"localhost:{app.port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "cspm-aws-ui"

        def log_message(self, fmt, *args):  # silencioso
            pass

        def _send(self, code, body: bytes, ctype="application/json", extra=None):
            self.send_response(code)
            self.send_header("Content-Type", f"{ctype}; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj, ensure_ascii=False).encode())

        def _guard(self, api: bool) -> bool:
            if self.headers.get("Host") not in allowed_hosts:
                self._send(HTTPStatus.FORBIDDEN, b'{"error":"host"}')
                return False
            if api and not secrets.compare_digest(self.headers.get("X-CSPM-Token", ""), app.token):
                self._send(HTTPStatus.FORBIDDEN, b'{"error":"token"}')
                return False
            app.last_seen = time.monotonic()
            return True

        def do_GET(self):  # noqa: N802
            path = self.path.split("?")[0]
            if path in ("/", "/index.html"):
                if not self._guard(api=False):
                    return
                nonce = secrets.token_urlsafe(16)
                html = (page.replace("__TOKEN__", app.token).replace("__NONCE__", nonce)
                        .replace("__VERSION__", __version__))
                csp = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                       "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
                return self._send(200, html.encode(), "text/html", {"Content-Security-Policy": csp})
            if not path.startswith("/api/") or not self._guard(api=True):
                if not path.startswith("/api/"):
                    self._send(404, b'{"error":"not found"}')
                return
            try:
                if path == "/api/status":
                    with app.lock:
                        return self._json(dict(app.job))
                if path == "/api/profiles":
                    return self._json({"profiles": profiles(), "version": __version__})
                if path == "/api/scans":
                    return self._json({"scans": app.list_scans()})
                if path == "/api/profiles/manage":
                    from . import profiles as pm
                    return self._json({"profiles": pm.list_profiles(), "config": str(pm.config_path()),
                                       "credentials": str(pm.credentials_path()),
                                       "login": app.login_job.status()})
                m = re.match(r"^/api/scans/([^/]+)(?:/export/(html|csv|json))?$", path)
                if m:
                    if m.group(2):
                        body, ctype = app.export(m.group(1), m.group(2))
                        return self._send(200, body, ctype)
                    return self._json(app.load(m.group(1)))
                self._json({"error": "not found"}, 404)
            except (ValueError, FileNotFoundError) as e:
                self._json({"error": str(e)}, 400)

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 10_000:
                raise ValueError("corpo grande demais")
            return json.loads(self.rfile.read(n) or b"{}")

        def do_POST(self):  # noqa: N802
            if not self._guard(api=True):
                return
            try:
                if self.path == "/api/scan":
                    b = self._body()
                    demo = bool(b.get("demo"))
                    profile = b.get("profile") or None
                    if not demo and profile is not None and profile not in profiles():
                        raise ValueError("perfil não encontrado no AWS CLI")
                    regions = b.get("regions", "all")
                    if regions != "all":
                        if not isinstance(regions, list) or not regions or \
                                not all(isinstance(r, str) and REGION_RE.match(r) for r in regions):
                            raise ValueError("regiões inválidas")
                    app.start_scan(profile, regions, demo, only_used=bool(b.get("only_used", False)))
                    return self._json({"ok": True}, 202)
                if self.path.startswith("/api/profiles/"):
                    from . import profiles as pm
                    b = self._body()
                    if self.path == "/api/profiles/test":
                        name = b.get("name") or ""
                        if name not in profiles():
                            raise ValueError("perfil não encontrado no AWS CLI")
                        return self._json(pm.test_profile(name))
                    if self.path == "/api/profiles/add":
                        return self._json(pm.add_key_profile(b.get("name"), b.get("key_id"), b.get("secret"),
                                                             b.get("region")))
                    if self.path == "/api/profiles/login":
                        app.login_job.start(b.get("name"), b.get("region"))
                        return self._json({"ok": True}, 202)
                if self.path == "/api/shutdown":
                    app.stop.set()
                    return self._json({"ok": True})
                self._json({"error": "not found"}, 404)
            except RuntimeError as e:
                self._json({"error": str(e)}, 409)
            except ValueError as e:
                self._json({"error": str(e)}, 400)

        def do_DELETE(self):  # noqa: N802
            if not self._guard(api=True):
                return
            m = re.match(r"^/api/scans/([^/]+)$", self.path)
            mp = re.match(r"^/api/profiles/([A-Za-z0-9_.-]{1,64})$", self.path)
            try:
                if mp:
                    from . import profiles as pm
                    return self._json(pm.remove_profile(mp.group(1)))
                if not m:
                    raise ValueError("not found")
                app.delete(m.group(1))
                self._json({"ok": True})
            except ValueError as e:
                self._json({"error": str(e)}, 400)

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # No Windows, SO_REUSEADDR deixa dois painéis escutarem na mesma porta: desliga lá.
    # Em Linux/macOS ele só evita "porta ocupada" logo após reiniciar (TIME_WAIT).
    allow_reuse_address = os.name != "nt"


def _say(msg: str):
    """Mostra no terminal quando existe um; no executável sem console vai só para o log."""
    logging.getLogger("cspm_aws.ui").info(msg)
    if sys.stdout is not None:
        print(msg, flush=True)


def serve(data_dir="cspm-output", port=8765, open_browser=True, idle_exit=None):
    """Sobe o painel. idle_exit (segundos): encerra quando a página fica fechada esse tempo."""
    httpd = app = None
    for p in range(port, port + 10):
        app = App(Path(data_dir), p)
        try:
            httpd = _Server(("127.0.0.1", p), make_handler(app))
            break
        except OSError:
            _say(f"porta {p} ocupada (o painel já está aberto?), tentando a próxima")
    if httpd is None:
        _say(f"nenhuma porta livre entre {port} e {port + 9}")
        return 2
    url = f"http://127.0.0.1:{app.port}/"
    _say(f"cspm-aws {__version__} · interface em {url}  (Ctrl+C para sair)")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    def watchdog():
        started = time.monotonic()
        while not app.stop.wait(2):
            if idle_exit is None:
                continue
            busy = app.job["state"] == "running"
            last = app.last_seen or started
            if not busy and time.monotonic() - last > idle_exit:
                _say("página fechada há um tempo; encerrando")
                break
        httpd.shutdown()

    threading.Thread(target=watchdog, daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
