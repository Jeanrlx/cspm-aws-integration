"""Linha de comando: cspm-aws scan | demo | checks."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from importlib import resources
from pathlib import Path

from . import __version__
from .checks import load_all
from .engine import build_inventory, load_allowlist, scan_inventory
from .models import Severity, Status
from .reporters import print_console, write_csv, write_html, write_json

FORMATS = ("html", "json", "csv")


def _csv_set(v):
    return {x.strip() for x in v.split(",") if x.strip()} if v else None


def _write_outputs(results, args, demo=False):
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    stamp = results[0].started_at[:19].replace(":", "").replace("-", "")
    paths = []
    for fmt in _csv_set(args.formats) or set(FORMATS):
        if fmt not in FORMATS:
            raise SystemExit(f"formato desconhecido: {fmt}")
        p = out / f"cspm-aws-{stamp}.{fmt}"
        {"html": lambda: write_html(results, p, demo=demo), "json": lambda: write_json(results, p),
         "csv": lambda: write_csv(results, p)}[fmt]()
        paths.append(p)
    print_console(results, color=sys.stdout.isatty() and not os.getenv("NO_COLOR"))
    print("\nRelatórios:\n" + "\n".join(f"  {p}" for p in sorted(paths)))


def _exit_code(results, fail_on):
    if not fail_on:
        return 0
    limit = Severity(fail_on).rank
    bad = [f for r in results for f in r.findings if f.status == Status.FAIL and f.severity.rank <= limit]
    return 3 if bad else 0


def cmd_scan(args):
    from .session import AwsSession

    allow = load_allowlist(args.allowlist) if args.allowlist else None
    services, check_ids = _csv_set(args.services), _csv_set(args.checks)
    results = []

    if args.inventory:
        inventories = [json.loads(Path(args.inventory).read_text(encoding="utf-8"))]
    else:
        targets = args.role_arn or [None]
        inventories = []
        for role in targets:
            s = AwsSession(profile=args.profile, role_arn=role, external_id=args.external_id,
                           default_region=args.default_region)
            regions = s.enabled_regions() if args.regions == "all" else sorted(_csv_set(args.regions))
            print(f"Coletando conta {'via ' + role if role else '(perfil local)'} em {len(regions)} região(ões)...")
            inv = build_inventory(s, regions, services=services, workers=args.workers)
            if args.save_inventory:
                p = Path(args.output_dir) / f"inventory-{inv['account_id']}.json"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps(inv, indent=2), encoding="utf-8")
                print(f"Inventário salvo em {p} (contém dados de configuração da conta, guarde com cuidado)")
            inventories.append(inv)

    for inv in inventories:
        results.append(scan_inventory(inv, allow, check_ids, services,
                                      only_used_regions=args.only_used_regions, home_region=args.default_region))
    _write_outputs(results, args)
    return _exit_code(results, args.fail_on)


def cmd_demo(args):
    data = resources.files("cspm_aws.data").joinpath("demo_inventory.json").read_text(encoding="utf-8")
    inv = json.loads(data)
    allow = load_allowlist(args.allowlist) if args.allowlist else None
    results = [scan_inventory(inv, allow)]
    _write_outputs(results, args, demo=True)
    return _exit_code(results, args.fail_on)


def cmd_checks(args):
    checks = sorted(load_all().values(), key=lambda c: (c.meta.service, c.meta.severity.rank, c.meta.id))
    if args.markdown:
        print("| ID | Serviço | Severidade | Checagem | Referência |\n|---|---|---|---|---|")
        for c in checks:
            m = c.meta
            refs = " · ".join(f"{k.replace('AWS Security Hub', 'Security Hub')} {v}" for k, v in m.compliance.items())
            print(f"| `{m.id}` | {m.service} | {m.severity.value} | {m.title} | {refs or 'Boa prática'} |")
    else:
        for c in checks:
            m = c.meta
            print(f"{m.id:<40} {m.service:<11} {m.severity.value:<9} {m.title}")
        print(f"\n{len(checks)} checagens")
    return 0


def cmd_ui(args) -> int:
    from .ui.server import serve
    return serve(data_dir=args.data_dir, port=args.port, open_browser=not args.no_browser)


def build_parser():
    p = argparse.ArgumentParser(prog="cspm-aws", description="Verificação de postura de segurança em contas AWS.")
    p.add_argument("--version", action="version", version=f"cspm-aws {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="mostra o progresso da coleta")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common_out(sp):
        sp.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS,
                        help="mostra o progresso da coleta")
        sp.add_argument("-o", "--output-dir", default="cspm-output", help="pasta dos relatórios (padrão: cspm-output)")
        sp.add_argument("-f", "--formats", default="html,json,csv", help="html,json,csv")
        sp.add_argument("--allowlist", help="JSON com exceções aceitas (FAIL vira MUTED)")
        sp.add_argument("--fail-on", choices=[s.value for s in Severity],
                        help="sai com código 3 se houver FAIL desta severidade ou maior (para CI)")

    s = sub.add_parser("scan", help="varre uma ou mais contas AWS")
    s.add_argument("--profile", help="perfil do AWS CLI")
    s.add_argument("--regions", default="all", help="'all' (padrão) ou lista: us-east-1,sa-east-1")
    s.add_argument("--default-region", default="us-east-1", help="região usada para chamadas globais")
    s.add_argument("--only-used-regions", action="store_true",
                   help="checagens regionais só onde há recursos (a região padrão entra sempre)")
    s.add_argument("--role-arn", action="append", help="role a assumir em outra conta (pode repetir)")
    s.add_argument("--external-id", help="ExternalId exigido pela role")
    s.add_argument("--services", help="limitar a serviços: iam,s3,ec2,cloudtrail,rds,kms,config,accessanalyzer,guardduty")
    s.add_argument("--checks", help="rodar só estas checagens (IDs separados por vírgula)")
    s.add_argument("--workers", type=int, default=8, help="chamadas paralelas (padrão 8)")
    s.add_argument("--save-inventory", action="store_true", help="salva o inventário coletado em JSON")
    s.add_argument("--inventory", help="avalia um inventário salvo, sem chamar a AWS")
    common_out(s)
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("demo", help="roda sobre uma conta fictícia, sem AWS")
    common_out(d)
    d.set_defaults(func=cmd_demo)

    c = sub.add_parser("checks", help="lista o catálogo de checagens")
    c.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS)
    c.add_argument("--markdown", action="store_true")
    c.set_defaults(func=cmd_checks)

    u = sub.add_parser("ui", help="abre a interface no navegador (análise com um clique)")
    u.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS)
    u.add_argument("--port", type=int, default=8765, help="porta local (padrão 8765)")
    u.add_argument("--data-dir", default="cspm-output", help="onde guardar o histórico (padrão cspm-output)")
    u.add_argument("--no-browser", action="store_true", help="não abre o navegador sozinho")
    u.set_defaults(func=cmd_ui)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as e:  # noqa: BLE001
        print(f"erro: {e}", file=sys.stderr)
        return 2
