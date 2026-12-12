"""Saídas: terminal, JSON, CSV e HTML."""

from __future__ import annotations

import csv
import json

from .. import __version__
from ..models import Status
from .html import render_html

CSV_FIELDS = ["account_id", "region", "service", "check_id", "status", "severity", "resource_id",
              "title", "detail", "compliance", "attack", "remediation", "muted_reason"]


def merged_summary(results: list) -> dict:
    """Resumo de uma ou várias contas."""
    agg = {"PASS": 0, "FAIL": 0, "ERROR": 0, "MUTED": 0}
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in results:
        s = r.summary()
        for k in agg:
            agg[k] += s["by_status"][k]
        for k in sev:
            sev[k] += s["fail_by_severity"][k]
    evaluated = agg["PASS"] + agg["FAIL"]
    return {"score": round(100 * agg["PASS"] / evaluated, 1) if evaluated else None,
            "by_status": agg, "fail_by_severity": sev}


def to_json(results: list) -> dict:
    from ..engine import attack_map
    am = attack_map()
    used = sorted({t for r in results for f in r.findings for t in f.attack})
    return {"tool": "cspm-aws", "version": __version__, "summary": merged_summary(results),
            "accounts": [r.to_dict() for r in results],
            "attack": {"source": am["source"], "techniques": {t: am["techniques"][t] for t in used}}}


def write_json(results: list, path: str):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(to_json(results), fh, indent=2, ensure_ascii=False)


def write_csv(results: list, path: str):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        for r in results:
            for f in r.findings:
                row = f.to_dict()
                row["compliance"] = "; ".join(f"{k} {v}" for k, v in f.compliance.items())
                row["attack"] = "; ".join(f.attack)
                w.writerow(row)


def write_html(results: list, path: str, demo: bool = False):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_html(results, merged_summary(results), demo=demo))


COLORS = {"critical": "\033[91m", "high": "\033[33m", "medium": "\033[93m", "low": "\033[37m"}
RESET = "\033[0m"


def print_console(results: list, color: bool = True, limit: int = 40):
    def c(sev, text):
        return f"{COLORS[sev]}{text}{RESET}" if color else text

    s = merged_summary(results)
    for r in results:
        print(f"\nConta {r.account_id} · {len(r.regions)} região(ões) · {len(r.findings)} resultados")
        for e in r.collection_errors:
            print(f"  ! coleta falhou: {e['service']} {e['region']}: {e['error']}")
    print(f"\nScore: {s['score']}%  |  " + "  ".join(f"{k}={v}" for k, v in s["by_status"].items()))
    print("FAIL por severidade: " + "  ".join(c(k, f"{k}={v}") for k, v in s["fail_by_severity"].items()))
    fails = [f for r in results for f in r.findings if f.status == Status.FAIL]
    if fails:
        print(f"\nPrincipais falhas ({min(limit, len(fails))} de {len(fails)}):")
    for f in fails[:limit]:
        print(f"  {c(f.severity.value, f'[{f.severity.value.upper():<8}]')} {f.check_id:<36} "
              f"{f.region:<14} {f.resource_id}  {f.detail}")
