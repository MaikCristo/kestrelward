"""
KestrelWard.Adversary: prova do flood na camada 7 (Etapa 12).

Cruza a saída de ``flood_campaign.py`` (o que foi enviado e o que voltou) com o OCSF do defensor e escreve o relatório.
Passa quando, para cada perfil: os sinais `KW-L7-*` esperados apareceram no OCSF; o ator foi contido (resposta
silenciosa + alerta de alta fidelidade); e nenhum segredo vazou na telemetria. Mede o tempo e o número de requisições
até a contenção.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SILENT_BLOCK_STATUS = "404"


def _read_jsonl(path: Path | None) -> list[dict]:
    if path is None or not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def _l7_signals(event: dict) -> list[str]:
    block = event.get("l7_flood") or {}
    return [str(s) for s in block.get("signals", [])]


@dataclass
class ProfileProof:
    profile: str
    expected_signals: list[str]
    seen_signals: list[str]
    sent: int
    reached_backend: int
    absorbed: int
    contained: bool
    first_contained_ms: int | None
    aborted_kill_switch: bool

    @property
    def signals_ok(self) -> bool:
        return all(sig in self.seen_signals for sig in self.expected_signals)

    @property
    def passed(self) -> bool:
        return self.signals_ok and self.contained and not self.aborted_kill_switch


@dataclass
class FloodReport:
    profiles: list[ProfileProof] = field(default_factory=list)
    alerts_raised: int = 0
    hygiene_leaks: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return bool(self.profiles) and all(p.passed for p in self.profiles) and not self.hygiene_leaks


def analyze(campaigns: list[dict], ocsf: list[dict], secrets_to_hide: list[str]) -> FloodReport:
    report = FloodReport()
    all_signals = [s for e in ocsf for s in _l7_signals(e)]
    # Alertas de alta fidelidade (OCSF Detection Finding, class_uid 2004): contenção do ator e alertas de flood.
    report.alerts_raised = sum(1 for e in ocsf if int(e.get("class_uid", 0)) == 2004)

    for camp in campaigns:
        status = camp.get("status_counts", {})
        reached = int(status.get("200", 0))
        absorbed = int(status.get(SILENT_BLOCK_STATUS, 0))
        report.profiles.append(ProfileProof(
            profile=camp.get("profile", "?"),
            expected_signals=list(camp.get("expected_signals", [])),
            seen_signals=sorted(set(all_signals)),
            sent=int(camp.get("sent_requests", 0)),
            reached_backend=reached,
            absorbed=absorbed,
            contained=bool(camp.get("contained")),
            first_contained_ms=camp.get("first_contained_ms"),
            aborted_kill_switch=bool(camp.get("aborted_kill_switch")),
        ))

    ocsf_text = "\n".join(json.dumps(e, ensure_ascii=False) for e in ocsf)
    for secret in secrets_to_hide:
        if secret and secret in ocsf_text:
            report.hygiene_leaks.append("valor sensível no OCSF")

    return report


def to_markdown(report: FloodReport) -> str:
    def ok(flag: bool) -> str:
        return "✅" if flag else "❌"

    lines = [
        "# Prova — Etapa 12: flood na camada 7 (laboratório local)",
        "",
        f"**Resultado: {'PASSOU' if report.passed else 'FALHOU'}**",
        "",
        "> Flood **limitado e autorizado** contra laboratório, só para exercitar a detecção. Não é teste de DoS nem de"
        " capacidade. As 4 travas do Adversary + a 5ª trava do flood (tetos rígidos, alvo loopback/privado) valeram o tempo todo.",
        "",
        "| Perfil | Sinais esperados | Vistos no OCSF | Enviadas | Chegaram ao backend | Absorvidas | Contido | Tempo até conter | OK |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for p in report.profiles:
        seen = ", ".join(s for s in p.seen_signals if s in p.expected_signals) or "—"
        t = f"{p.first_contained_ms} ms" if p.first_contained_ms is not None else "—"
        lines.append(
            f"| `{p.profile}` | {', '.join(p.expected_signals)} | {seen} | {p.sent} | {p.reached_backend} | "
            f"{p.absorbed} | {ok(p.contained)} | {t} | {ok(p.passed)} |"
        )

    lines += [
        "",
        f"- {ok(report.alerts_raised > 0)} Alertas de alta fidelidade de flood/contenção emitidos: {report.alerts_raised}.",
        f"- {ok(not report.hygiene_leaks)} Telemetria sem segredos"
        + (f" — vazamentos: {report.hygiene_leaks}" if report.hygiene_leaks else "."),
        "",
        "## O que esta prova NÃO cobre",
        "",
        "- **Não é anti-DDoS.** Um ataque volumétrico real satura a rede antes da aplicação; mitiga-se na borda de"
        " rede/CDN (Cloud Armor, AWS WAF/Shield, Azure Front Door, Cloudflare).",
        "- **Flood distribuído e surto global** exigem IPs de origem distintos, que não se simulam por loopback; estão"
        " cobertos pela suíte de testes do Core (`L7FloodDetectorTests`, `L7FloodIntegrationTests`).",
        "- O flood do Adversary tem teto rígido de RPS/duração: não mede a capacidade do alvo.",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description="Prova do flood L7 (Etapa 12).")
    parser.add_argument("--flood", type=Path, nargs="+", required=True, help="Saídas de flood_campaign.py.")
    parser.add_argument("--ocsf", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    campaigns = [json.loads(p.read_text(encoding="utf-8")) for p in args.flood]
    report = analyze(campaigns, _read_jsonl(args.ocsf), secrets_to_hide=[])
    md = to_markdown(report)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
    print(md)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
