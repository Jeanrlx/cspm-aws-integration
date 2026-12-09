"""
report_html.py
Gera um painel HTML autocontido (sem dependências externas) a partir do
resultado de rules.evaluate().
"""

import html
import json

SEV_LABEL = {"CRITICAL": "Crítico", "HIGH": "Alto", "MEDIUM": "Médio", "LOW": "Baixo"}

TEMPLATE = """<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AWS · postura e ameaças</title>
<meta name="claude:search" content="Painel de segurança em nuvem AWS com dados de exemplo: postura de configuração (CSPM) por severidade e serviço, com referência ao CIS AWS Foundations Benchmark, e detecção de ameaças em eventos do CloudTrail numa linha do tempo com técnicas do MITRE ATT&CK. Layout escuro e claro, em português.">
<style>
:root{--bg:#fafafa;--fg:#111;--mut:#666;--line:#e3e3e3;--card:#fff;
--crit:#c62828;--high:#e65100;--med:#b8860b;--low:#607d8b}
@media (prefers-color-scheme:dark){:root{--bg:#0d0d0d;--fg:#eee;--mut:#999;--line:#262626;--card:#151515;
--crit:#ef5350;--high:#ff8a3d;--med:#e0b341;--low:#90a4ae}}
:root[data-theme=light]{--bg:#fafafa;--fg:#111;--mut:#666;--line:#e3e3e3;--card:#fff;--crit:#c62828;--high:#e65100;--med:#b8860b;--low:#607d8b}
:root[data-theme=dark]{--bg:#0d0d0d;--fg:#eee;--mut:#999;--line:#262626;--card:#151515;--crit:#ef5350;--high:#ff8a3d;--med:#e0b341;--low:#90a4ae}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1040px;margin:0 auto;padding:40px 20px 64px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;gap:16px;align-items:flex-end;border-bottom:1px solid var(--line);padding-bottom:20px}
h1{font-size:26px;margin:0 0 4px;letter-spacing:-.02em}
.sub{color:var(--mut);font-size:14px}
.tag{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:2px 10px;font-size:12px;color:var(--mut);margin:6px 6px 0 0}
.tag.demo{border-color:var(--med);color:var(--med)}
.meta{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--mut);text-align:right}
.flow{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:24px 0;font:13px ui-monospace,Menlo,monospace;color:var(--mut)}
.flow span{border:1px solid var(--line);background:var(--card);border-radius:8px;padding:6px 10px;color:var(--fg)}
.kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:8px 0 28px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;cursor:pointer;text-align:left;color:inherit;font:inherit}
.kpi[aria-pressed=true]{outline:2px solid var(--fg)}
.kpi b{display:block;font-size:28px;line-height:1.1}
.kpi small{color:var(--mut)}
.kpi.CRITICAL b{color:var(--crit)}.kpi.HIGH b{color:var(--high)}.kpi.MEDIUM b{color:var(--med)}.kpi.LOW b{color:var(--low)}
h2{font-size:15px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut);margin:28px 0 12px}
.bars{display:grid;gap:8px}
.bar{display:grid;grid-template-columns:110px 1fr 40px;gap:10px;align-items:center;font-size:14px}
.track{display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--line)}
.track i{display:block;height:100%}
.CRITICAL-bg{background:var(--crit)}.HIGH-bg{background:var(--high)}.MEDIUM-bg{background:var(--med)}.LOW-bg{background:var(--low)}
.list{display:grid;gap:10px}
details{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:0 16px}
summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:84px 90px 1fr auto;gap:12px;align-items:center;padding:12px 0}
summary::-webkit-details-marker{display:none}
.sev{font-size:12px;font-weight:600;border-radius:6px;padding:2px 8px;text-align:center;color:#fff}
.svc{font:12px ui-monospace,Menlo,monospace;color:var(--mut)}
.res{font:12px ui-monospace,Menlo,monospace;color:var(--mut);text-align:right;overflow-wrap:anywhere}
.body{border-top:1px solid var(--line);padding:12px 0 16px;display:grid;gap:6px;font-size:14px}
.body em{font-style:normal;color:var(--mut);display:inline-block;min-width:96px}
.flow{flex-direction:column;align-items:flex-start}
.flow div{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.lead{color:var(--mut);font-size:14px;margin:-4px 0 14px}
.tl{position:relative;display:grid;gap:10px;padding-left:22px}
.tl:before{content:"";position:absolute;left:6px;top:6px;bottom:6px;width:2px;background:var(--line)}
.tl details{position:relative}
.tl details:before{content:"";position:absolute;left:-21px;top:18px;width:12px;height:12px;border-radius:50%;background:var(--dot);border:2px solid var(--bg)}
.tl summary{grid-template-columns:52px 84px 1fr auto}
.when{font:13px ui-monospace,Menlo,monospace;color:var(--mut)}
.ttp{font:12px ui-monospace,Menlo,monospace;border:1px solid var(--line);border-radius:6px;padding:2px 8px;color:var(--fg);white-space:nowrap}
.rel{color:var(--fg);border-left:3px solid var(--high);padding-left:10px}
.body ol{margin:4px 0 0;padding-left:18px;font:12px ui-monospace,Menlo,monospace;color:var(--mut)}
@media (max-width:720px){.tl summary{grid-template-columns:44px 72px minmax(0,1fr)}.tl .ttp{display:none}}
footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);color:var(--mut);font-size:13px}
@media (max-width:720px){.kpis{grid-template-columns:repeat(2,1fr)}.kpi.ALL{grid-column:span 2}
summary{grid-template-columns:72px 1fr}.svc,.res{display:none}.meta{text-align:left}}
</style>
</head>
<body>
<main>
<header>
  <div>
    <h1>AWS · postura e ameaças</h1>
    <div class="sub">Configuração de IAM, EC2, S3, CloudTrail e RDS, mais detecção de ameaças nos logs do CloudTrail</div>
    <span class="tag">Projeto acadêmico em equipe · FIAP</span>__DEMO_TAG__
  </div>
  <div class="meta">região __REGION__<br>coleta __COLLECTED__</div>
</header>

<div class="flow" aria-label="Fluxo">
  <div><span>configuração da conta</span>→<span>boto3 (somente leitura)</span>→<span>17 regras de postura</span>→<span>painel</span></div>
  <div><span>eventos do CloudTrail</span>→<span>arquivo ou LookupEvents</span>→<span>regras de detecção</span>→<span>painel</span></div>
</div>

<div class="kpis" role="group" aria-label="Filtrar por severidade">__KPIS__</div>

<h2>Postura · por serviço</h2>
<div class="bars">__BARS__</div>

<h2>Postura · findings <span id="count"></span></h2>
<div class="list" id="list">__ITEMS__</div>
__LOGS__

<footer>Severidades definidas pelo projeto. Postura: controles do AWS Security Hub e CIS AWS Foundations Benchmark v5.0.0; "Boa prática" indica regra sem controle equivalente. Ameaças: técnicas do MITRE ATT&amp;CK (Cloud).__SKIPPED__</footer>
</main>
<script>
(function(){
  var btns=document.querySelectorAll('.kpi'),items=document.querySelectorAll('#list details'),count=document.getElementById('count');
  function apply(sev){var n=0;items.forEach(function(d){var show=sev==='ALL'||d.dataset.sev===sev;d.hidden=!show;if(show)n++;});
    btns.forEach(function(b){b.setAttribute('aria-pressed',b.dataset.sev===sev);});count.textContent='('+n+')';}
  btns.forEach(function(b){b.addEventListener('click',function(){apply(b.dataset.sev);});});
  apply('ALL');
})();
</script>
</body>
</html>
"""


def _e(s):
    return html.escape(str(s if s is not None else "—"))


def render(result: dict, demo: bool = False, logs: dict = None) -> str:
    sevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    kpis = [f'<button class="kpi ALL" data-sev="ALL"><b>{result["total"]}</b><small>Total</small></button>']
    kpis += [
        f'<button class="kpi {s}" data-sev="{s}"><b>{result["summary"][s]}</b><small>{SEV_LABEL[s]}</small></button>'
        for s in sevs
    ]

    by_svc = {}
    for f in result["findings"]:
        by_svc.setdefault(f["service"], {s: 0 for s in sevs})[f["severity"]] += 1
    top = max((sum(v.values()) for v in by_svc.values()), default=1)
    bars = []
    for svc, counts in sorted(by_svc.items(), key=lambda kv: -sum(kv[1].values())):
        total = sum(counts.values())
        segs = "".join(
            f'<i class="{s}-bg" style="width:{counts[s] / top * 100:.1f}%" title="{SEV_LABEL[s]}: {counts[s]}"></i>'
            for s in sevs if counts[s]
        )
        bars.append(f'<div class="bar"><span>{_e(svc)}</span><div class="track">{segs}</div><b>{total}</b></div>')

    items = []
    for f in result["findings"]:
        items.append(
            f'<details data-sev="{f["severity"]}"><summary>'
            f'<span class="sev {f["severity"]}-bg">{SEV_LABEL[f["severity"]]}</span>'
            f'<span class="svc">{_e(f["service"])}</span>'
            f'<span>{_e(f["title"])}</span>'
            f'<span class="res">{_e(f["resource"])}</span></summary>'
            f'<div class="body">'
            f'<div><em>Recurso</em>{_e(f["resource"])}</div>'
            f'<div><em>Detalhe</em>{_e(f["detail"])}</div>'
            f'<div><em>Correção</em>{_e(f["remediation"])}</div>'
            f'<div><em>Referência</em>{_e(f["reference"])}</div>'
            f'</div></details>'
        )

    skipped = ""
    if result.get("skipped_services"):
        skipped = " Serviços não avaliados (erro na coleta): " + _e(", ".join(result["skipped_services"])) + "."

    return (TEMPLATE
            .replace("__DEMO_TAG__", '<span class="tag demo">Dados de exemplo, conta fictícia</span>' if demo else "")
            .replace("__REGION__", _e(result.get("region")))
            .replace("__COLLECTED__", _e((result.get("collected_at") or "")[:19].replace("T", " ")))
            .replace("__KPIS__", "".join(kpis))
            .replace("__BARS__", "".join(bars))
            .replace("__ITEMS__", "".join(items))
            .replace("__SKIPPED__", skipped)
            .replace("__LOGS__", render_logs(logs, demo)))


SEV_VAR = {"CRITICAL": "--crit", "HIGH": "--high", "MEDIUM": "--med", "LOW": "--low"}


def render_logs(logs, demo=False):
    if not logs:
        return ""
    a, b = logs["period"]
    counts = ", ".join(f'{logs["summary"][s]} {SEV_LABEL[s].lower()}' for s in SEV_LABEL if logs["summary"][s])
    lead = (f'{logs["events_analyzed"]} eventos{" de exemplo" if demo else ""} entre '
            f'{_e((a or "")[:16].replace("T", " "))} e {_e((b or "")[:16].replace("T", " "))} UTC · '
            f'{logs["total"]} alertas ({counts or "nenhum"})')
    items = []
    for al in logs["alerts"]:
        evs = "".join(f"<li>{_e(x)}</li>" for x in al["events"][:15])
        more = f"<li>… +{len(al['events']) - 15}</li>" if len(al["events"]) > 15 else ""
        rel = (f'<div class="rel">Ligado ao finding de postura: {_e(al["related"])}</div>'
               if al.get("related") else "")
        items.append(
            f'<details style="--dot:var({SEV_VAR[al["severity"]]})"><summary>'
            f'<span class="when">{_e(al["time"][11:16])}</span>'
            f'<span class="sev {al["severity"]}-bg">{SEV_LABEL[al["severity"]]}</span>'
            f'<span>{_e(al["title"])}</span>'
            f'<span class="ttp">{_e(al["technique"].split(" ")[0])}</span></summary>'
            f'<div class="body">'
            f'<div><em>Quem</em>{_e(al["actor"])} · {_e(al["source_ip"])}</div>'
            f'<div><em>Detalhe</em>{_e(al["detail"])}</div>'
            f'<div><em>MITRE</em>{_e(al["technique"])}</div>{rel}'
            f'<div><em>Eventos</em><ol>{evs}{more}</ol></div>'
            f'</div></details>'
        )
    body = "".join(items) or '<p class="lead">Nenhum alerta no período.</p>'
    return (f'<h2>Ameaças · linha do tempo do CloudTrail</h2><p class="lead">{lead}</p>'
            f'<div class="tl">{body}</div>')


def save(result: dict, path: str, demo: bool = False, logs: dict = None) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render(result, demo=demo, logs=logs))
    return path


if __name__ == "__main__":
    import sys
    with open(sys.argv[1]) as fh:
        print(render(json.load(fh)))
