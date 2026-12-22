#!/usr/bin/env python3
"""
KestrelWard.Adversary — relatório de prova de detecção por assinaturas (Etapa 8).

Cruza as sondas do corpus (`signature_corpus.json`) com o log OCSF do DEFENSOR (.jsonl) e responde, por
sonda e por família: o payload chegou? foi detectado pela família esperada? por quais regras (KW-SIG-*-NNNN)
e com qual CWE? O resultado é a evidência documentável ("rodamos o Adversary contra o SEC e o defensor
detectou X de Y técnicas, mapeadas a OWASP/CWE/MITRE").

Somente leitura de arquivos locais — não toca a rede.

Uso:
    python signature_proof.py --ocsf logs/kestrelward-ocsf.jsonl [--engagement-id eng-123] \
        [--out-md docs/provas/etapa8-sec.md] [--out-json prova.json]

No Cloud Run, exporte antes os eventos do Cloud Logging para .jsonl (um `jsonPayload` por linha).
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import parse_qs

from signature_corpus import DEFAULT_CORPUS_PATH, PROBE_MARKER_PARAM, SignatureProbe, load_corpus


@dataclass
class ProbeResult:
    probe: SignatureProbe
    observed: bool = False
    detected: bool = False
    families: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)


def _iter_events(lines: Iterable[str]) -> Iterable[dict[str, Any]]:
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        # Exportações do Cloud Logging trazem o evento em `jsonPayload`.
        yield evt.get("jsonPayload", evt) if isinstance(evt, dict) else {}


def _probe_id_of(evt: dict[str, Any]) -> str | None:
    query = (evt.get("http_request") or {}).get("query_sanitized") or ""
    values = parse_qs(query.lstrip("?")).get(PROBE_MARKER_PARAM)
    return values[0] if values else None


def correlate(
    probes: Iterable[SignatureProbe],
    ocsf_lines: Iterable[str],
    engagement_id: str | None = None,
) -> list[ProbeResult]:
    """Correlaciona sondas com eventos OCSF pelo marcador `kw_probe` (e, opcionalmente, pelo engajamento)."""
    results = {p.probe_id: ProbeResult(probe=p) for p in probes}
    for evt in _iter_events(ocsf_lines):
        pid = _probe_id_of(evt)
        if pid is None or pid not in results:
            continue
        if engagement_id is not None:
            eng = evt.get("engagement") or {}
            if eng.get("engagement_id") != engagement_id:
                continue

        res = results[pid]
        res.observed = True
        det = evt.get("detection") or {}
        for fam in det.get("signatures") or []:
            if fam not in res.families:
                res.families.append(fam)
        for rule in det.get("rules") or []:
            if rule not in res.rules:
                res.rules.append(rule)
        for cwe in det.get("cwes") or []:
            if cwe not in res.cwes:
                res.cwes.append(cwe)
        res.detected = res.detected or res.probe.family in res.families
    return list(results.values())


def summarize(results: list[ProbeResult]) -> dict[str, Any]:
    by_family: dict[str, dict[str, int]] = {}
    for r in results:
        fam = by_family.setdefault(r.probe.family, {"sent": 0, "observed": 0, "detected": 0})
        fam["sent"] += 1
        fam["observed"] += int(r.observed)
        fam["detected"] += int(r.detected)
    observed = sum(r.observed for r in results)
    detected = sum(r.detected for r in results)
    return {
        "probes": len(results),
        "observed": observed,
        "detected": detected,
        "detection_rate_over_observed": round(detected / observed, 4) if observed else 0.0,
        "families": by_family,
        "distinct_rules": sorted({rule for r in results for rule in r.rules}),
        "distinct_cwes": sorted({c for r in results for c in r.cwes}),
    }


def to_markdown(results: list[ProbeResult], summary: dict[str, Any], engagement_id: str | None) -> str:
    lines = [
        "# Prova de detecção por assinaturas — KestrelWard (Etapa 8)",
        "",
        f"- Engajamento: `{engagement_id or 'todos'}`",
        f"- Sondas no corpus: **{summary['probes']}** · observadas no OCSF: **{summary['observed']}** · "
        f"detectadas pela família esperada: **{summary['detected']}** "
        f"({summary['detection_rate_over_observed']:.0%} das observadas)",
        f"- Regras distintas acionadas: **{len(summary['distinct_rules'])}** · CWEs: {', '.join(summary['distinct_cwes']) or '—'}",
        "",
        "> Somente detecção/telemetria: o defensor **não** bloqueia por assinatura. Sonda não observada = não chegou",
        "> ao defensor (rede, rota, contenção de IP) — não é o mesmo que detecção falha.",
        "",
        "| Família | Enviadas | Observadas | Detectadas |",
        "|---|---:|---:|---:|",
    ]
    for fam, c in sorted(summary["families"].items()):
        lines.append(f"| `{fam}` | {c['sent']} | {c['observed']} | {c['detected']} |")
    lines += ["", "| Sonda | Família esperada | Resultado | Regras | CWE |", "|---|---|---|---|---|"]
    for r in results:
        status = "✅ detectada" if r.detected else ("⚠️ observada, não detectada" if r.observed else "— não observada")
        rules = ", ".join(r.rules[:4]) + (" …" if len(r.rules) > 4 else "")
        lines.append(f"| `{r.probe.probe_id}` | `{r.probe.family}` | {status} | {rules or '—'} | {', '.join(r.cwes) or '—'} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    # Consoles Windows (cp1252) não imprimem emoji: troca o caractere em vez de abortar o relatório.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(description="Relatório de prova de detecção por assinaturas (Etapa 8).")
    ap.add_argument("--ocsf", required=True, type=Path, help="Log OCSF do defensor (.jsonl).")
    ap.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS_PATH, help="Corpus de sondas (JSON).")
    ap.add_argument("--engagement-id", default=None, help="Filtra pelo engajamento (rótulo verificado).")
    ap.add_argument("--out-md", type=Path, default=None, help="Grava o relatório em Markdown.")
    ap.add_argument("--out-json", type=Path, default=None, help="Grava o resumo em JSON.")
    ap.add_argument("--min-detection-rate", type=float, default=None,
                    help="Falha (exit 1) se a taxa de detecção sobre observadas ficar abaixo deste valor (0..1).")
    args = ap.parse_args(argv)

    probes = load_corpus(args.corpus)
    with args.ocsf.open(encoding="utf-8") as fh:
        results = correlate(probes, fh, args.engagement_id)
    summary = summarize(results)
    md = to_markdown(results, summary, args.engagement_id)

    print(md)
    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(md, encoding="utf-8")
    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        payload = {"summary": summary, "results": [
            {"probe_id": r.probe.probe_id, "family": r.probe.family, "observed": r.observed, "detected": r.detected,
             "families": r.families, "rules": r.rules, "cwes": r.cwes} for r in results]}
        args.out_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    if summary["observed"] == 0:
        print("[ERRO] nenhuma sonda observada no OCSF — o defensor recebeu o tráfego? (LogAllRequests/EmitToStdout)",
              file=sys.stderr)
        return 2
    if args.min_detection_rate is not None and summary["detection_rate_over_observed"] < args.min_detection_rate:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
