"""Painel HTML autocontido (sem dependências externas)."""

from __future__ import annotations

import html
from collections import OrderedDict

from .. import __version__

SEV = OrderedDict([("critical", "Crítico"), ("high", "Alto"), ("medium", "Médio"), ("low", "Baixo")])
STATUS_LABEL = {"FAIL": "Falha", "PASS": "OK", "ERROR": "Erro", "MUTED": "Exceção"}

CSS = """
:root{color-scheme:light dark;--bg:#fafafa;--fg:#111;--mut:#666;--line:#e3e3e3;--card:#fff;
--crit:#c62828;--high:#e65100;--med:#b8860b;--low:#607d8b;--ok:#2e7d32;--err:#6a1b9a}
@media (prefers-color-scheme:dark){:root{--bg:#0d0d0d;--fg:#eee;--mut:#999;--line:#262626;--card:#151515;
--crit:#ef5350;--high:#ff8a3d;--med:#e0b341;--low:#90a4ae;--ok:#66bb6a;--err:#ba68c8}}
:root[data-theme=light]{color-scheme:light;--bg:#fafafa;--fg:#111;--mut:#666;--line:#e3e3e3;--card:#fff;
--crit:#c62828;--high:#e65100;--med:#b8860b;--low:#607d8b;--ok:#2e7d32;--err:#6a1b9a}
:root[data-theme=dark]{color-scheme:dark;--bg:#0d0d0d;--fg:#eee;--mut:#999;--line:#262626;--card:#151515;
--crit:#ef5350;--high:#ff8a3d;--med:#e0b341;--low:#90a4ae;--ok:#66bb6a;--err:#ba68c8}
*{box-sizing:border-box;min-width:0}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1080px;margin:0 auto;padding:36px 20px 64px}
header{display:grid;grid-template-columns:1fr auto;gap:24px;align-items:center;border-bottom:1px solid var(--line);padding-bottom:24px}
h1{font-size:28px;margin:0 0 4px;letter-spacing:-.02em;line-height:1.1}
.sub{color:var(--mut);font-size:14px}
.tag{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:2px 10px;font-size:12px;color:var(--mut);margin:8px 6px 0 0}
.tag.demo{border-color:var(--med);color:var(--med)}
.mono{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mut)}
.ring{width:120px;height:120px;position:relative}
.ring svg{width:100%;height:100%;transform:rotate(-90deg)}
.ring b{position:absolute;inset:0;display:grid;place-items:center;font-size:28px}
.ring small{position:absolute;left:0;bottom:22px;width:100%;text-align:center;color:var(--mut);font-size:11px}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;cursor:pointer;text-align:left;color:inherit;font:inherit;min-height:44px}
.kpi[aria-pressed=true]{outline:2px solid var(--fg)}
.kpi b{display:block;font-size:28px;line-height:1.1}
.kpi small{color:var(--mut)}
.critical{--c:var(--crit)}.high{--c:var(--high)}.medium{--c:var(--med)}.low{--c:var(--low)}
.kpi b{color:var(--c)}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut);margin:28px 0 12px}
.bars{display:grid;gap:8px}
.bar{display:grid;grid-template-columns:110px 1fr 70px;gap:10px;align-items:center;font-size:14px}
.track{display:flex;height:10px;border-radius:5px;overflow:hidden;background:var(--line)}
.track i{display:block;height:100%}
.bar .n{text-align:right;font:12px ui-monospace,Menlo,monospace;color:var(--mut)}
.controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:8px 0 14px}
.chip{border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:999px;padding:8px 14px;font:inherit;font-size:13px;cursor:pointer;min-height:36px}
.chip[aria-pressed=true]{background:var(--fg);color:var(--bg);border-color:var(--fg)}
select,input{font:inherit;font-size:16px;border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:8px;padding:6px 10px;min-height:36px}
input{flex:1;min-width:160px}
.list{display:grid;gap:10px}
details{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:0 16px}
summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:78px 1fr auto;gap:12px;align-items:center;padding:12px 0}
summary::-webkit-details-marker{display:none}
.sev{font-size:12px;font-weight:600;border-radius:6px;padding:2px 8px;text-align:center;color:#fff;background:var(--c)}
.t{display:grid;gap:2px}.t span{font:12px ui-monospace,Menlo,monospace;color:var(--mut)}
.cnt{font:12px ui-monospace,Menlo,monospace;white-space:nowrap}
.cnt .f{color:var(--crit)}.cnt .p{color:var(--ok)}.cnt .e{color:var(--err)}
.body{border-top:1px solid var(--line);padding:12px 0 16px;display:grid;gap:8px;font-size:14px}
.body em{font-style:normal;color:var(--mut);display:inline-block;min-width:92px}
.refs span{display:inline-block;border:1px solid var(--line);border-radius:6px;padding:1px 8px;margin:0 6px 4px 0;font:12px ui-monospace,Menlo,monospace}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-top:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{color:var(--mut);font-weight:500}
.st{font:600 11px ui-monospace,Menlo,monospace}
.st.FAIL{color:var(--crit)}.st.PASS{color:var(--ok)}.st.ERROR{color:var(--err)}.st.MUTED{color:var(--mut)}
.empty{color:var(--mut);padding:20px 0}
footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);color:var(--mut);font-size:13px}
@media (max-width:640px){header{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(2,1fr)}
summary{grid-template-columns:64px 1fr}.cnt{grid-column:2}.bar{grid-template-columns:84px 1fr 56px}
table thead{display:none}table tr{display:grid;padding:6px 0;border-top:1px solid var(--line)}td{border:0;padding:2px 0}}
"""

JS = """
(function(){
var st='FAIL',sev='',items=[].slice.call(document.querySelectorAll('#list details'));
var q=document.getElementById('q'),svc=document.getElementById('svc'),cnt=document.getElementById('count'),empty=document.getElementById('empty');
function apply(){var n=0,term=q.value.toLowerCase();
items.forEach(function(d){var show=(!st||d.dataset.st.indexOf(st)>=0)&&(!sev||(d.dataset.sev===sev&&d.dataset.st.indexOf('FAIL')>=0))
&&(!svc.value||d.dataset.svc===svc.value)&&(!term||d.textContent.toLowerCase().indexOf(term)>=0);d.hidden=!show;if(show)n++;});
cnt.textContent='('+n+')';empty.hidden=n>0;}
document.querySelectorAll('.chip').forEach(function(b){b.addEventListener('click',function(){st=b.dataset.st;
document.querySelectorAll('.chip').forEach(function(x){x.setAttribute('aria-pressed',x===b);});apply();});});
document.querySelectorAll('.kpi').forEach(function(b){b.addEventListener('click',function(){sev=sev===b.dataset.sev?'':b.dataset.sev;
document.querySelectorAll('.kpi').forEach(function(x){x.setAttribute('aria-pressed',x.dataset.sev===sev);});apply();});});
q.addEventListener('input',apply);svc.addEventListener('change',apply);apply();
})();
"""


def e(v) -> str:
    return html.escape("" if v is None else str(v))


def _groups(results):
    groups = OrderedDict()
    for r in results:
        for f in r.findings:
            g = groups.setdefault(f.check_id, {"f": f, "rows": [], "count": {"FAIL": 0, "PASS": 0, "ERROR": 0, "MUTED": 0}})
            g["rows"].append(f)
            g["count"][f.status.value] += 1
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(groups.values(), key=lambda g: (g["count"]["FAIL"] == 0, order[g["f"].severity.value], g["f"].service))


def _ring(score):
    pct = score or 0
    c = 2 * 3.14159 * 52
    color = "var(--ok)" if pct >= 80 else "var(--med)" if pct >= 50 else "var(--crit)"
    return (f'<div class="ring" role="img" aria-label="Score {e(score)}%"><svg viewBox="0 0 120 120">'
            f'<circle cx="60" cy="60" r="52" fill="none" stroke="var(--line)" stroke-width="10"/>'
            f'<circle cx="60" cy="60" r="52" fill="none" stroke="{color}" stroke-width="10" stroke-linecap="round" '
            f'stroke-dasharray="{c * pct / 100:.1f} {c:.1f}"/></svg>'
            f'<b>{"—" if score is None else f"{score:g}%"}</b><small>aprovado</small></div>')


def render_html(results: list, summary: dict, demo: bool = False) -> str:
    groups = _groups(results)
    accounts = ", ".join(r.account_id for r in results)
    regions = sorted({x for r in results for x in r.regions})
    skipped = sorted({x for r in results for x in getattr(r, "skipped_regions", [])})
    when = min((r.started_at for r in results), default="")[:16].replace("T", " ")

    kpis = "".join(f'<button class="kpi {k}" data-sev="{k}" aria-pressed="false"><b>{summary["fail_by_severity"][k]}</b>'
                   f'<small>{v}</small></button>' for k, v in SEV.items())

    by_svc = {}
    for g in groups:
        s = by_svc.setdefault(g["f"].service, {"PASS": 0, "FAIL": 0})
        s["PASS"] += g["count"]["PASS"]
        s["FAIL"] += g["count"]["FAIL"]
    bars = []
    for svc, c in sorted(by_svc.items(), key=lambda kv: -kv[1]["FAIL"]):
        tot = c["PASS"] + c["FAIL"] or 1
        bars.append(f'<div class="bar"><span>{e(svc)}</span><div class="track">'
                    f'<i style="width:{100 * c["FAIL"] / tot:.1f}%;background:var(--crit)"></i>'
                    f'<i style="width:{100 * c["PASS"] / tot:.1f}%;background:var(--ok)"></i></div>'
                    f'<span class="n">{c["FAIL"]}✗ {c["PASS"]}✓</span></div>')

    cards = []
    for g in groups:
        f, cnt = g["f"], g["count"]
        states = " ".join(k for k, v in cnt.items() if v)
        refs = "".join(f"<span>{e(k)} {e(v)}</span>" for k, v in f.compliance.items()) or "<span>Boa prática</span>"
        refs += "".join(f"<span>MITRE ATT&amp;CK {e(t)}</span>" for t in getattr(f, "attack", []))
        rows = "".join(
            f'<tr><td><span class="st {x.status.value}">{STATUS_LABEL[x.status.value]}</span></td>'
            f'<td>{e(x.resource_id)}</td><td class="mono">{e(x.region)}{" · " + e(x.account_id) if len(results) > 1 else ""}</td>'
            f'<td>{e(x.muted_reason or x.detail)}</td></tr>'
            for x in sorted(g["rows"], key=lambda x: ["FAIL", "ERROR", "MUTED", "PASS"].index(x.status.value)))
        counts = " ".join(
            f'<span class="{cls}">{cnt[k]} {lbl}</span>'
            for k, cls, lbl in (("FAIL", "f", "falha"), ("PASS", "p", "ok"), ("ERROR", "e", "erro"), ("MUTED", "m", "exceção"))
            if cnt[k])
        cards.append(
            f'<details data-st="{states}" data-sev="{f.severity.value}" data-svc="{e(f.service)}">'
            f'<summary><span class="sev {f.severity.value}">{SEV[f.severity.value]}</span>'
            f'<span class="t">{e(f.title)}<span>{e(f.service)} · {e(f.check_id)}</span></span>'
            f'<span class="cnt">{counts}</span></summary>'
            f'<div class="body"><div><em>Risco</em>{e(f.risk)}</div><div><em>Correção</em>{e(f.remediation)}</div>'
            f'<div class="refs"><em>Referência</em>{refs}</div>'
            f'<table><thead><tr><th>Status</th><th>Recurso</th><th>Região</th><th>Detalhe</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div></details>')

    errors = [x for r in results for x in r.collection_errors]
    err_html = ""
    if errors:
        err_html = ("<h2>Coletas com falha</h2><table><tbody>" + "".join(
            f'<tr><td>{e(x["service"])}</td><td class="mono">{e(x["region"])}</td><td>{e(x["error"])}</td></tr>'
            for x in errors) + "</tbody></table>")

    services = "".join(f'<option value="{e(s)}">{e(s)}</option>' for s in sorted(by_svc))
    chips = "".join(f'<button class="chip" data-st="{k}" aria-pressed="{str(k == "FAIL").lower()}">{v}</button>'
                    for k, v in (("FAIL", "Falhas"), ("PASS", "Aprovadas"), ("ERROR", "Erros"),
                                 ("MUTED", "Exceções"), ("", "Todas")))
    bs = summary["by_status"]
    demo_tag = '<span class="tag demo">Dados de exemplo, conta fictícia</span>' if demo else ""

    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>CSPM AWS · relatório</title>
<meta name="claude:search" content="Relatório de CSPM (postura de segurança em nuvem) de uma conta AWS. Mostra score de conformidade, falhas por severidade e por serviço, e checagens com recursos afetados, risco, correção e referência ao CIS AWS Foundations Benchmark e ao AWS Security Hub. Filtros por status, severidade, serviço e busca.">
<style>{CSS}</style></head><body><main>
<header><div><h1>Postura de segurança AWS</h1>
<div class="sub">{bs["FAIL"]} falhas e {bs["PASS"]} aprovações em {len(groups)} checagens · conta {e(accounts)} · {len(regions)} região(ões){f" · {len(skipped)} sem recursos ignoradas" if skipped else ""}</div>
<span class="tag">Projeto acadêmico · FIAP</span>{demo_tag}<div class="mono" style="margin-top:8px">coleta {e(when)} UTC · cspm-aws {e(__version__)}</div></div>
{_ring(summary["score"])}</header>
<h2>Falhas por severidade</h2><div class="kpis">{kpis}</div>
<h2>Por serviço</h2><div class="bars">{"".join(bars)}</div>
<h2>Checagens <span id="count"></span></h2>
<div class="controls">{chips}<select id="svc" aria-label="Serviço"><option value="">Todos os serviços</option>{services}</select>
<input id="q" type="search" placeholder="Buscar recurso ou checagem" aria-label="Buscar"></div>
<div class="list" id="list">{"".join(cards)}</div><p class="empty" id="empty" hidden>Nada com esse filtro.</p>
{err_html}
<footer>Score = aprovados ÷ (aprovados + falhas). Severidades definidas pelo projeto. Referências: CIS AWS Foundations Benchmark v5.0.0 e controles do AWS Security Hub; "Boa prática" indica checagem sem controle equivalente.</footer>
</main><script>{JS}</script></body></html>"""
