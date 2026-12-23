"""Dashboard SOC do KestrelWard (Etapa 16) — HTML estático, offline, auto-contido.

Gera UMA página HTML sem servidor, sem JavaScript e sem nenhum recurso externo (nada de CDN): o cliente abre o arquivo
e "vê o sistema dele sendo protegido". Isso é deliberado — self-host trivial, seguro (CSP-friendly) e sem telemetria.

Segurança: os eventos contêm dados controlados pelo atacante (caminho, user-agent, rule_id). TODO valor dinâmico é
escapado com `html.escape` para o próprio dashboard não virar um alvo de XSS armazenado.
"""
from __future__ import annotations

import html
from collections import Counter
from datetime import datetime, timezone

from correlate import KillChainCase, STAGE_ORDER

# Paleta acessível (contraste alto em fundo claro).
_SEV_COLOR = {1: "#64748b", 2: "#0369a1", 3: "#b45309", 4: "#c2410c", 5: "#b91c1c"}
_STAGE_LABEL = {"recon": "Reconhecimento", "attempt": "Tentativa", "canary": "Canary (isca)",
                "reuse": "Reuso (confirmado)", "containment": "Contenção"}
_STAGE_COLOR = {"recon": "#64748b", "attempt": "#b45309", "canary": "#7c3aed",
                "reuse": "#b91c1c", "containment": "#15803d"}


def _e(v) -> str:
    return html.escape(str(v if v is not None else ""), quote=True)


def _bar(label: str, value: int, maxv: int, color: str) -> str:
    pct = 0 if maxv <= 0 else int(round(100 * value / maxv))
    return (
        f'<div class="row"><span class="lbl">{_e(label)}</span>'
        f'<span class="track"><span class="fill" style="width:{pct}%;background:{color}"></span></span>'
        f'<span class="val">{value}</span></div>'
    )


def _kpi(label: str, value, accent: str = "#0f172a") -> str:
    return (f'<div class="kpi"><div class="kpi-v" style="color:{accent}">{_e(value)}</div>'
            f'<div class="kpi-l">{_e(label)}</div></div>')


def render(events: list[dict], cases: list[KillChainCase], title: str = "KestrelWard — SOC") -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    total = len(events)
    alerts = sum(1 for e in events if int(e.get("class_uid", 0) or 0) == 2004)
    contained_actors = sum(1 for c in cases if c.contained)
    significant = [c for c in cases if c.significant]

    sev = Counter(int(e.get("severity_id", 0) or 0) for e in events)
    sev_max = max(sev.values()) if sev else 0
    sev_bars = "".join(
        _bar({1: "Informacional", 2: "Baixa", 3: "Média", 4: "Alta", 5: "Crítica"}.get(s, f"sev {s}"),
             sev.get(s, 0), sev_max, _SEV_COLOR.get(s, "#64748b"))
        for s in (5, 4, 3, 2, 1) if sev.get(s, 0) > 0
    ) or '<p class="muted">Sem eventos.</p>'

    stage_counts = Counter()
    for c in cases:
        for s in c.stages:
            stage_counts[s] += 1
    stage_max = max(stage_counts.values()) if stage_counts else 0
    funnel = "".join(
        _bar(_STAGE_LABEL[s], stage_counts.get(s, 0), stage_max, _STAGE_COLOR[s])
        for s in sorted(STAGE_ORDER, key=lambda x: STAGE_ORDER[x]) if stage_counts.get(s, 0) > 0
    ) or '<p class="muted">Nenhuma cadeia reconstruída.</p>'

    # Casos significativos.
    if significant:
        rows = []
        for c in significant[:50]:
            chain = " → ".join(
                f'<span class="chip" style="background:{_STAGE_COLOR[s]}">{_e(_STAGE_LABEL[s])}</span>'
                for s in c.stages)
            tech = ", ".join(_e(t) for t in c.techniques[:6]) or "—"
            rows.append(
                f"<tr><td class='mono'>{_e(c.actor)}</td><td>{chain}</td>"
                f"<td>{_e(c.depth)}</td><td>{_e(c.max_severity)}</td>"
                f"<td>{'✅' if c.contained else '—'}</td><td>{tech}</td>"
                f"<td>{_e(c.event_count)}</td></tr>")
        cases_html = ("<table><thead><tr><th>Ator</th><th>Kill-chain</th><th>Prof.</th><th>Sev.</th>"
                      "<th>Contido</th><th>Técnicas (MITRE)</th><th>Eventos</th></tr></thead><tbody>"
                      + "".join(rows) + "</tbody></table>")
    else:
        cases_html = '<p class="muted">Nenhum caso significativo (reuso confirmado, contenção ou cadeia ≥3 estágios).</p>'

    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(title)}</title>
<style>
  :root {{ color-scheme: light dark; }}
  * {{ box-sizing: border-box; }}
  body {{ font: 15px/1.5 system-ui,Segoe UI,Roboto,Helvetica,Arial,sans-serif; margin:0; color:#0f172a; background:#f8fafc; }}
  header {{ background:#0f172a; color:#fff; padding:20px 28px; }}
  header h1 {{ margin:0; font-size:20px; }} header p {{ margin:4px 0 0; color:#94a3b8; font-size:13px; }}
  .wrap {{ max-width:1100px; margin:0 auto; padding:24px 28px; }}
  .banner {{ background:#fef3c7; border:1px solid #f59e0b; color:#92400e; padding:10px 14px; border-radius:8px; font-size:13px; margin-bottom:20px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:14px; margin-bottom:24px; }}
  .kpi {{ background:#fff; border:1px solid #e2e8f0; border-radius:10px; padding:16px; }}
  .kpi-v {{ font-size:28px; font-weight:700; }} .kpi-l {{ font-size:13px; color:#64748b; margin-top:4px; }}
  section {{ background:#fff; border:1px solid #e2e8f0; border-radius:10px; padding:18px 20px; margin-bottom:20px; }}
  section h2 {{ margin:0 0 14px; font-size:15px; }}
  .row {{ display:flex; align-items:center; gap:10px; margin:6px 0; }}
  .lbl {{ width:120px; font-size:13px; color:#334155; }} .val {{ width:46px; text-align:right; font-variant-numeric:tabular-nums; }}
  .track {{ flex:1; background:#f1f5f9; border-radius:6px; height:16px; overflow:hidden; }}
  .fill {{ display:block; height:100%; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #e2e8f0; vertical-align:top; }}
  th {{ color:#64748b; font-weight:600; }}
  .mono {{ font-family:ui-monospace,Consolas,monospace; }}
  .chip {{ color:#fff; padding:2px 8px; border-radius:999px; font-size:11px; white-space:nowrap; margin-right:4px; display:inline-block; }}
  .muted {{ color:#94a3b8; font-size:13px; }}
  footer {{ max-width:1100px; margin:0 auto; padding:0 28px 32px; color:#94a3b8; font-size:12px; }}
</style></head>
<body>
<header><h1>{_e(title)}</h1><p>Gerado em {_e(now)} · camada de aplicação/API · complementa (não substitui) EDR/SIEM/anti-DDoS</p></header>
<div class="wrap">
  <div class="banner">Visão de análise sobre a telemetria OCSF já emitida. O KestrelWard <b>detecta e correlaciona</b>;
  a contenção é do motor (Etapa 9/11), com humano no controle. Este painel não decide bloqueio.</div>
  <div class="kpis">
    {_kpi("Eventos", total)}
    {_kpi("Alertas (alta fidelidade)", alerts, "#b45309")}
    {_kpi("Atores contidos", contained_actors, "#15803d")}
    {_kpi("Casos de kill-chain", len(significant), "#b91c1c")}
  </div>
  <section><h2>Kill-chain (atores por estágio alcançado)</h2>{funnel}</section>
  <section><h2>Eventos por severidade</h2>{sev_bars}</section>
  <section><h2>Casos significativos</h2>{cases_html}</section>
</div>
<footer>KestrelWard · dashboard SOC estático e offline · sem recursos externos, sem telemetria.</footer>
</body></html>
"""
