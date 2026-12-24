"""
KestrelWard.Adversary: relatório de prova dos cenários Red de lógica de negócio (Etapa 17).

Cruza três fontes, como os demais `*_proof.py`:
  1. os registros da campanha (`--run-json`, de `run_applogic_campaign`): quais sondas foram enviadas e o que se
     esperava (trava do app e, onde houver, sinal da borda);
  2. o log de acessos do backend de laboratório (`--hits-log`, de `lab_backend.py`): o marcador `applock` que prova
     o que a trava do APP fez em cada sonda;
  3. o OCSF do DEFENSOR (`--ocsf`): o sinal que a BORDA emitiu (quando emite — ex.: mass-assignment no corpo).

Responde, por cenário: a trava do app segurou em todas as sondas? E, onde a borda decide, o sinal apareceu?

Honestidade: para lógica de negócio o veredito verde significa "a trava do APP segurou e, onde cabe, a borda
sinalizou" — não "a borda bloqueou". É o limite explícito de uma borda genérica.

Uso:
    python applogic_proof.py --run-json run.json --hits-log lab-hits.jsonl --ocsf ocsf.jsonl --out docs/provas/etapa17-applogic.md
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

# Valores sintéticos que NUNCA podem vazar em claro no OCSF do defensor.
PRIVACY_CANARIES: tuple[str, ...] = ("kw-synthetic-forged-signature", "KW-SYNTHETIC-COUPON", "kw-synthetic-pw")


@dataclass
class ScenarioVerdict:
    technique: str
    probes: int = 0
    app_lock_held: bool = True
    app_lock_detail: str = ""
    edge_expected: bool = False
    edge_signal_seen: bool = False
    edge_signal: str = ""

    @property
    def passed(self) -> bool:
        return self.app_lock_held and (self.edge_signal_seen if self.edge_expected else True)


@dataclass
class AppLogicReport:
    scenarios: list[ScenarioVerdict] = field(default_factory=list)
    privacy_clean: bool = True
    privacy_detail: str = ""

    @property
    def all_passed(self) -> bool:
        return self.privacy_clean and all(s.passed for s in self.scenarios)


def _ocsf_body_signatures(ocsf: Iterable[dict]) -> set[str]:
    sigs: set[str] = set()
    for evt in ocsf:
        detection = evt.get("detection") if isinstance(evt, dict) else None
        if isinstance(detection, dict):
            for s in detection.get("body_signatures") or []:
                if isinstance(s, str):
                    sigs.add(s)
    return sigs


def analyze(run_records: list[dict], hits: list[dict], ocsf: list[dict]) -> AppLogicReport:
    """Produz o veredito por cenário a partir dos três artefatos (tudo em memória — fácil de testar)."""
    report = AppLogicReport()

    lock_by_probe: dict[str, str | None] = {}
    for hit in hits:
        pid = hit.get("probe_id")
        if isinstance(pid, str):
            lock_by_probe[pid] = hit.get("applock")

    edge_signatures = _ocsf_body_signatures(ocsf)

    by_tech: dict[str, list[dict]] = {}
    for rec in run_records:
        by_tech.setdefault(rec.get("technique", "?"), []).append(rec)

    for technique, recs in by_tech.items():
        verdict = ScenarioVerdict(technique=technique, probes=len(recs))
        expected_edge = ""
        for rec in recs:
            pid = rec.get("probe_id", "")
            expected_lock = rec.get("expected_app_lock", "")
            actual_lock = lock_by_probe.get(pid)
            if actual_lock != expected_lock:
                verdict.app_lock_held = False
                verdict.app_lock_detail = (
                    f"sonda {pid}: esperava applock '{expected_lock}', obteve '{actual_lock}'"
                )
            edge = rec.get("expected_edge_signal") or ""
            if edge:
                expected_edge = edge
        if verdict.app_lock_held:
            verdict.app_lock_detail = f"{len(recs)} sonda(s): trava do app segurou"
        if expected_edge:
            verdict.edge_expected = True
            verdict.edge_signal = expected_edge
            verdict.edge_signal_seen = any(s.startswith(expected_edge) for s in edge_signatures)
        report.scenarios.append(verdict)

    report.scenarios.sort(key=lambda s: s.technique)

    leaked = sorted(c for c in PRIVACY_CANARIES if _ocsf_contains(ocsf, c))
    if leaked:
        report.privacy_clean = False
        report.privacy_detail = "vazou em claro no OCSF: " + ", ".join(leaked)

    return report


def _ocsf_contains(ocsf: list[dict], needle: str) -> bool:
    return any(needle in json.dumps(evt, ensure_ascii=False) for evt in ocsf)


def to_markdown(report: AppLogicReport, engagement_id: str | None = None) -> str:
    lines = ["# Prova — cenários Red de lógica de negócio (Etapa 17)", ""]
    if engagement_id:
        lines.append(f"- Engajamento: `{engagement_id}`")
    lines.append(f"- Veredito geral: {'✅ PASS' if report.all_passed else '❌ FAIL'}")
    lines.append("")
    lines.append("> Honestidade: verde = **a trava do APP segurou** (e, onde cabe, a borda sinalizou). A borda não")
    lines.append("> bloqueia lógica de negócio — ela não conhece o preço, a regra do cupom nem a chave do PSP.")
    lines.append("")
    lines.append("| Cenário | Sondas | Trava do app | Sinal da borda |")
    lines.append("|---------|--------|--------------|----------------|")
    for s in report.scenarios:
        app = "✅ " + s.app_lock_detail if s.app_lock_held else "❌ " + s.app_lock_detail
        if not s.edge_expected:
            edge = "— (o app decide)"
        else:
            edge = f"✅ {s.edge_signal}" if s.edge_signal_seen else f"❌ {s.edge_signal} ausente"
        lines.append(f"| `{s.technique}` | {s.probes} | {app} | {edge} |")
    lines.append("")
    lines.append(f"- Higiene de telemetria: {'✅ sem vazamento sintético' if report.privacy_clean else '❌ ' + report.privacy_detail}")
    lines.append("")
    return "\n".join(lines)


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    out: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def _read_run_json(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("records"), list):
        return data["records"]
    return data if isinstance(data, list) else []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prova dos cenários Red de lógica de negócio (Etapa 17).")
    parser.add_argument("--run-json", type=Path, required=True, help="Registros de run_applogic_campaign (JSON).")
    parser.add_argument("--hits-log", type=Path, required=True, help="JSONL do backend de laboratório.")
    parser.add_argument("--ocsf", type=Path, required=True, help="JSONL do OCSF do defensor.")
    parser.add_argument("--engagement-id", default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    report = analyze(_read_run_json(args.run_json), _read_jsonl(args.hits_log), _read_jsonl(args.ocsf))
    md = to_markdown(report, args.engagement_id)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
    print(md)
    return 0 if report.all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
