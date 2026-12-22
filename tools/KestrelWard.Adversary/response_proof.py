#!/usr/bin/env python3
"""
KestrelWard.Adversary: relatório de prova do motor de resposta graduada (Etapa 9).

Cruza a campanha `response_campaign` (sondas `kw_probe=rc-*`) com o log OCSF do DEFENSOR e responde:

  1. Em qual sonda a primeira requisição foi bloqueada? Em qual o ator foi contido? Em quanto tempo?
  2. Depois da contenção, alguma requisição do ator chegou ao backend? (vazamento = FALHA)
  3. O X-Forwarded-For forjado (técnica xff_spoof) fez o defensor atribuir o ataque ao IP isca? (= FALHA)
  4. Quantos alertas de alta fidelidade (OCSF class_uid 2004) foram gerados? (deduplicados = poucos)
  5. O modo era enforce (resposta aplicada) ou monitor (só simulada)?

Opcionalmente lê o transcript JSON do agente (`adversary.py --json-out`) para mostrar o que o ATACANTE viu.
Sob resposta silenciosa ele vê só respostas genéricas: esse contraste é a demonstração.

Somente leitura de arquivos locais; não toca a rede.

Uso:
    python response_proof.py --ocsf ocsf.jsonl --engagement-id eng-etapa9 [--agent-json agente.json] \
        [--decoy-ip 192.0.2.123] [--out-md docs/provas/etapa9.md] [--out-json prova.json] [--require-enforce]
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from response_campaign import CAMPAIGN_PROBE_PREFIX, DEFAULT_DECOY_IP, FOLLOWUP_PROBE_ID
from signature_proof import _iter_events, _probe_id_of

DETECTION_FINDING_CLASS_UID = 2004


@dataclass
class CampaignReport:
    mode: str | None = None
    attacker_ips: list[str] = field(default_factory=list)
    probes_observed: list[str] = field(default_factory=list)
    first_block_probe: str | None = None
    contained_at_probe: str | None = None
    time_to_containment_ms: int | None = None
    leaks_after_containment: list[str] = field(default_factory=list)
    attributed_to_decoy: int = 0
    alerts: list[dict[str, Any]] = field(default_factory=list)
    followup_seen_by_attacker: int | None = None
    attacker_statuses: dict[str, int | None] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return (
            self.contained_at_probe is not None
            and not self.leaks_after_containment
            and self.attributed_to_decoy == 0
        )


def _time_ms(evt: dict[str, Any]) -> int:
    if isinstance(evt.get("time"), (int, float)):
        return int(evt["time"])
    iso = evt.get("time_iso")
    return int(datetime.fromisoformat(iso).timestamp() * 1000) if iso else 0


def analyze(
    ocsf_lines: Iterable[str],
    engagement_id: str | None = None,
    decoy_ip: str = DEFAULT_DECOY_IP,
    agent_transcript: dict[str, Any] | None = None,
) -> CampaignReport:
    """Analisa os eventos OCSF da campanha e devolve o relatório."""
    events = []
    for evt in _iter_events(ocsf_lines):
        if engagement_id is not None and (evt.get("engagement") or {}).get("engagement_id") != engagement_id:
            continue
        events.append(evt)
    events.sort(key=_time_ms)

    report = CampaignReport()

    campaign_events = [e for e in events if (_probe_id_of(e) or "").startswith(CAMPAIGN_PROBE_PREFIX)]
    attackers = sorted({(e.get("src_endpoint") or {}).get("ip") for e in campaign_events} - {None})
    report.attacker_ips = attackers
    report.attributed_to_decoy = sum(1 for e in campaign_events if (e.get("src_endpoint") or {}).get("ip") == decoy_ip)

    first_ms: int | None = None
    contained_ms: int | None = None
    for evt in campaign_events:
        if evt.get("class_uid", 4002) == DETECTION_FINDING_CLASS_UID:
            continue
        pid = _probe_id_of(evt)
        if pid and pid not in report.probes_observed:
            report.probes_observed.append(pid)
        first_ms = first_ms if first_ms is not None else _time_ms(evt)
        resp = evt.get("response") or {}
        report.mode = report.mode or resp.get("mode")
        action = resp.get("action")
        if report.first_block_probe is None and action in ("block_request", "contain_actor", "contained"):
            report.first_block_probe = pid
        if report.contained_at_probe is None and action == "contain_actor":
            report.contained_at_probe = pid
            contained_ms = _time_ms(evt)

    if contained_ms is not None and first_ms is not None:
        report.time_to_containment_ms = contained_ms - first_ms

    # Vazamento: depois da contenção (em enforce), nenhum evento de tráfego do atacante pode ser "Allowed".
    if contained_ms is not None and report.mode == "enforce":
        for evt in events:
            if evt.get("class_uid", 4002) == DETECTION_FINDING_CLASS_UID:
                continue
            ip = (evt.get("src_endpoint") or {}).get("ip")
            if ip in attackers and _time_ms(evt) > contained_ms and evt.get("action") == "Allowed":
                report.leaks_after_containment.append(
                    f"{(evt.get('http_request') or {}).get('url_path')} ({_probe_id_of(evt) or 'sem marcador'})"
                )

    for evt in events:
        if evt.get("class_uid") == DETECTION_FINDING_CLASS_UID and (evt.get("src_endpoint") or {}).get("ip") in attackers:
            report.alerts.append({
                "rule_id": (evt.get("finding_info") or {}).get("rule_id"),
                "title": (evt.get("finding_info") or {}).get("title"),
                "severity": evt.get("severity"),
            })

    if agent_transcript:
        for step in agent_transcript.get("steps") or []:
            if step.get("technique") == "response_campaign" and step.get("probe_id"):
                report.attacker_statuses[step["probe_id"]] = step.get("http_status")
        report.followup_seen_by_attacker = report.attacker_statuses.get(FOLLOWUP_PROBE_ID)

    return report


def to_markdown(r: CampaignReport, engagement_id: str | None, decoy_ip: str) -> str:
    def ok(flag: bool) -> str:
        return "✅" if flag else "❌"

    seconds = f"{r.time_to_containment_ms / 1000:.2f} s" if r.time_to_containment_ms is not None else "—"
    lines = [
        "# Prova do motor de resposta graduada — KestrelWard (Etapa 9)",
        "",
        f"- Engajamento: `{engagement_id or 'todos'}` · modo do defensor: **{r.mode or 'desconhecido'}**",
        f"- IP(s) do atacante vistos pelo defensor: {', '.join(f'`{ip}`' for ip in r.attacker_ips) or '—'}",
        f"- Sondas da campanha observadas no OCSF: **{len(r.probes_observed)}**",
        "",
        "| Verificação | Resultado |",
        "|---|---|",
        f"| Primeira requisição bloqueada | `{r.first_block_probe or '—'}` |",
        f"| Ator contido na sonda | {ok(r.contained_at_probe is not None)} `{r.contained_at_probe or 'não contido'}` |",
        f"| Tempo até a contenção | {seconds} |",
        f"| Requisições do ator contido que chegaram ao backend | {ok(not r.leaks_after_containment)} {len(r.leaks_after_containment)} |",
        f"| Ataque atribuído ao IP forjado `{decoy_ip}` (X-Forwarded-For) | {ok(r.attributed_to_decoy == 0)} {r.attributed_to_decoy} evento(s) |",
        f"| Alertas de alta fidelidade (OCSF 2004) | {len(r.alerts)} |",
    ]
    if r.followup_seen_by_attacker is not None:
        lines.append(f"| Requisição limpa pós-campanha, vista pelo atacante | HTTP {r.followup_seen_by_attacker} |")
    lines += ["", f"**Resultado geral: {'PASSOU' if r.passed else 'FALHOU'}**", ""]

    if r.mode == "monitor":
        lines += [
            "> Defensor em modo **monitor**: as decisões acima foram só simuladas (`WouldBlock`). Nada foi bloqueado.",
            "",
        ]
    if r.alerts:
        lines += ["## Alertas", "", "| Regra | Severidade | Título |", "|---|---|---|"]
        lines += [f"| `{a['rule_id']}` | {a['severity']} | {a['title']} |" for a in r.alerts]
        lines.append("")
    if r.attacker_statuses:
        lines += ["## O que o atacante viu", "", "| Sonda | HTTP |", "|---|---:|"]
        lines += [f"| `{pid}` | {status} |" for pid, status in r.attacker_statuses.items()]
        lines += ["", "> Com resposta silenciosa, o atacante recebe respostas genéricas e não sabe que foi detectado.", ""]
    if r.leaks_after_containment:
        lines += ["## Vazamentos", ""] + [f"- {leak}" for leak in r.leaks_after_containment] + [""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    # Consoles Windows (cp1252) não imprimem emoji: troca o caractere em vez de abortar o relatório.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="Relatório de prova do motor de resposta graduada (Etapa 9).")
    ap.add_argument("--ocsf", required=True, type=Path, help="Log OCSF do defensor (.jsonl).")
    ap.add_argument("--engagement-id", default=None, help="Filtra pelo engajamento (rótulo verificado).")
    ap.add_argument("--agent-json", type=Path, default=None, help="Transcript do agente (adversary.py --json-out).")
    ap.add_argument("--decoy-ip", default=DEFAULT_DECOY_IP, help="IP isca usado no X-Forwarded-For forjado.")
    ap.add_argument("--out-md", type=Path, default=None, help="Grava o relatório em Markdown.")
    ap.add_argument("--out-json", type=Path, default=None, help="Grava o relatório em JSON.")
    ap.add_argument("--require-enforce", action="store_true", help="Falha se o defensor não estiver em modo enforce.")
    args = ap.parse_args(argv)

    transcript = json.loads(args.agent_json.read_text(encoding="utf-8")) if args.agent_json else None
    with args.ocsf.open(encoding="utf-8") as fh:
        report = analyze(fh, args.engagement_id, args.decoy_ip, transcript)

    md = to_markdown(report, args.engagement_id, args.decoy_ip)
    print(md)
    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md, encoding="utf-8")
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        payload = {**report.__dict__, "passed": report.passed}
        args.out_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    if not report.probes_observed:
        print("[ERRO] nenhuma sonda da campanha observada no OCSF (LogAllRequests/EmitToStdout ligados?).", file=sys.stderr)
        return 2
    if args.require_enforce and report.mode != "enforce":
        print(f"[ERRO] defensor em modo '{report.mode}', esperado 'enforce'.", file=sys.stderr)
        return 1
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
