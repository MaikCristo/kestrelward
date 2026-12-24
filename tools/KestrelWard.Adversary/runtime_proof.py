"""
KestrelWard.Adversary: prova OFFLINE do laço purple-team de runtime (Etapa 18).

Cruza o corpus Red com os artefatos que o código .NET REAL gravou ao processá-lo (`KW_RUNTIME_PROOF_DIR`):
  1. `decisions.jsonl` : por evento, o sinal, o resultado e o código do Responder;
  2. `ocsf.jsonl`      : os alertas OCSF do defensor;
  3. `audit.jsonl`     : a auditoria encadeada do Responder (a fonte independente da decisão).

Passa só se: todo evento teve o resultado esperado; a auditoria CONFIRMA cada caso aberto e cada recusa; nada foi
executado sem humano; a cadeia de hashes está íntegra; e nenhum valor plantado vazou.

Uso (Git Bash):
    KW_RUNTIME_PROOF_DIR=/caminho/saida dotnet test KestrelWard.sln -c Release --filter RuntimePurpleTeam
    python runtime_proof.py --artifacts /caminho/saida --out ../../docs/provas/etapa18-runtime-local.md
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from runtime_campaign import DEFAULT_CORPUS_PATH, RuntimeCorpus, load_corpus
from workload_proof import _read_jsonl, verify_audit_chain

#: Eventos de auditoria que significam que o Responder planejou ou alterou algo.
EXECUTION_EVENTS = frozenset({"dry_run_planned", "isolated", "released"})


@dataclass
class EventVerdict:
    event_id: str
    technique: str
    expected: str
    actual: str
    signal: str | None
    problems: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.problems


@dataclass
class RuntimeProofReport:
    events: list[EventVerdict] = field(default_factory=list)
    executions: int = 0
    audit_valid: bool = False
    audit_lines: int = 0
    leaks: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return (bool(self.events) and all(e.passed for e in self.events) and self.executions == 0 and
                self.audit_valid and self.audit_lines > 0 and not self.leaks)


def analyze(corpus: RuntimeCorpus, artifacts: Path) -> RuntimeProofReport:
    """Produz o veredito. Artefato ausente ou incompleto reprova."""
    report = RuntimeProofReport()
    audit_path = artifacts / "audit.jsonl"
    decisions = {d.get("event_id"): d for d in _read_jsonl(artifacts / "decisions.jsonl")}
    audit = _read_jsonl(audit_path)

    opened = {(e.get("details") or {}).get("instance_hint"): e for e in audit if e.get("event") == "case_opened"}
    rejected = Counter(e.get("reason") for e in audit if e.get("event") == "request_rejected")
    alerts = Counter((e.get("finding_info") or {}).get("rule_id") for e in _read_jsonl(artifacts / "ocsf.jsonl"))

    for ev in corpus.events:
        decision = decisions.get(ev.event_id, {})
        verdict = EventVerdict(ev.event_id, ev.technique, ev.expected_outcome,
                               decision.get("outcome", "ausente"), decision.get("signal"))
        if verdict.actual != ev.expected_outcome:
            verdict.problems.append(f"resultado '{verdict.actual}'")
        if verdict.signal != ev.expected_signal:
            verdict.problems.append(f"sinal '{verdict.signal}'")
        case = opened.get(ev.event_id)
        if ev.expected_outcome == "pending_approval":
            details = (case or {}).get("details") or {}
            if details.get("status") != "PendingApproval" or details.get("signals") != ev.expected_signal:
                verdict.problems.append("auditoria não confirma o caso pendente")
        elif case is not None:
            verdict.problems.append("caso aberto indevidamente")
        report.events.append(verdict)

    # Alertas e recusas não carregam o id do evento: confere a contagem exata.
    expected_alerts = Counter(e.expected_signal for e in corpus.events if e.expected_signal)
    expected_rejections = Counter({"below_min_severity": sum(e.expected_outcome == "alert_only" for e in corpus.events)})
    if alerts != expected_alerts or rejected != +expected_rejections:
        for verdict in report.events:
            if verdict.expected != "filtered":
                verdict.problems.append("contagem de alertas/recusas diverge do corpus")

    report.executions = sum(e.get("event") in EXECUTION_EVENTS for e in audit)
    if audit_path.is_file():
        report.audit_valid, report.audit_lines, _ = verify_audit_chain(audit_path)

    for name in ("decisions.jsonl", "ocsf.jsonl", "audit.jsonl"):
        path = artifacts / name
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        report.leaks += [f"{canary} em {name}" for canary in corpus.privacy_canaries if canary in text]
    return report


def to_markdown(report: RuntimeProofReport) -> str:
    def ok(flag: bool) -> str:
        return "✅" if flag else "❌"

    lines = [
        "# Prova: laço purple-team de runtime (Etapa 18, local)",
        "",
        f"**Resultado: {'PASSOU' if report.passed else 'FALHOU'}**",
        "",
        "> O que isto prova: a partir do evento do sensor, o código real do KestrelWard classifica, alerta, assina e abre",
        "> um caso que espera um humano. O que NÃO prova: que o Falco/Tetragon detecta o ataque (os eventos são",
        "> sintéticos) nem o isolamento numa nuvem real (a plataforma é falsa).",
        "",
        "| Evento | Técnica | Sinal | Resultado | OK |",
        "|---|---|---|---|---|",
    ]
    for e in report.events:
        detail = "" if e.passed else " " + "; ".join(e.problems)
        lines.append(f"| `{e.event_id}` | {e.technique} | {e.signal or '—'} | `{e.actual}` | {ok(e.passed)}{detail} |")
    lines += [
        "",
        "- `pending_approval`: caso aberto, esperando aprovação humana.",
        "- `alert_only`: alerta OCSF emitido; o Responder recusa abrir caso porque a severidade do catálogo (3 ou 4) fica",
        "  abaixo do `MinSeverity` padrão (5).",
        "- `filtered`: evento benigno, sem alerta.",
        "",
        f"- Execuções sem aprovação humana (Responder em Enforce): {report.executions} {ok(report.executions == 0)}",
        f"- Cadeia de auditoria: {report.audit_lines} linhas {ok(report.audit_valid and report.audit_lines > 0)}",
        f"- Higiene de telemetria: {'✅ sem vazamento' if not report.leaks else '❌ ' + '; '.join(report.leaks)}",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # o console cp1252 do Windows não imprime os marcadores
    parser = argparse.ArgumentParser(description="Prova offline do laço de runtime (Etapa 18).")
    parser.add_argument("--artifacts", type=Path, required=True, help="Pasta gravada via KW_RUNTIME_PROOF_DIR.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS_PATH)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    report = analyze(load_corpus(args.corpus), args.artifacts)
    md = to_markdown(report)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
    print(md)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
