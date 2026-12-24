"""
KestrelWard.Posture — CLI de conformidade (Etapa 17).

Lê um ou mais snapshots JSON (um por nuvem, para avaliação multi-nuvem), roda as checagens e emite um relatório
Markdown + JSON. **Offline e read-only**: só lê os arquivos que o operador forneceu; não toca a rede nem credenciais.

Uso:
    python posture_scan.py --snapshot gcp.json --snapshot aws.json --out relatorio.md --json achados.json
    # sai != 0 se houver achado de severidade >= --fail-on (padrão: high)
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from posture_checks import run_all
from posture_model import CRITICAL, HIGH, INFO, LOW, MEDIUM, Finding, severity_rank
from posture_providers import load_snapshot


def to_markdown(findings: list[Finding], environment: str = "") -> str:
    counts = Counter(f.severity for f in findings)
    lines = ["# Relatório de postura — KestrelWard (Etapa 17)", ""]
    if environment:
        lines.append(f"- Ambiente: `{environment}`")
    lines.append(
        "- Totais: " + ", ".join(f"{s}: {counts.get(s, 0)}" for s in (CRITICAL, HIGH, MEDIUM, LOW, INFO))
    )
    lines.append("")
    lines.append("> Checagem **opt-in, offline e read-only**. KestrelWard aponta e recomenda; não corrige postura de")
    lines.append("> nuvem nem a bloqueia na borda. Não substitui um CSPM completo.")
    lines.append("")
    if not findings:
        lines.append("✅ Nenhum achado nas checagens cobertas.")
        return "\n".join(lines) + "\n"
    lines.append("| Sev | Regra | Recurso | Achado | Recomendação |")
    lines.append("|-----|-------|---------|--------|--------------|")
    for f in findings:
        lines.append(
            f"| {f.severity} | `{f.rule_id}` | `{f.provider}:{f.resource}` | {f.title} | {f.recommendation} |"
        )
    lines.append("")
    return "\n".join(lines) + "\n"


def _load_raw(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: snapshot deve ser um objeto JSON com o campo 'provider'.")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Checagem de postura multi-nuvem do KestrelWard (offline, read-only).")
    parser.add_argument("--snapshot", type=Path, action="append", required=True,
                        help="Arquivo JSON de snapshot (repetível, um por nuvem).")
    parser.add_argument("--out", type=Path, default=None, help="Caminho do relatório Markdown.")
    parser.add_argument("--json", dest="json_out", type=Path, default=None, help="Caminho dos achados em JSON.")
    parser.add_argument("--fail-on", choices=(CRITICAL, HIGH, MEDIUM, LOW, INFO), default=HIGH,
                        help="Severidade mínima que faz o comando sair != 0 (padrão: high).")
    args = parser.parse_args(argv)

    findings: list[Finding] = []
    environment = ""
    for path in args.snapshot:
        raw = _load_raw(path)
        environment = environment or raw.get("environment", "")
        snapshot = load_snapshot(raw)
        findings.extend(run_all(snapshot))
    findings.sort(key=lambda f: severity_rank(f.severity), reverse=True)

    md = to_markdown(findings, environment)
    print(md)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            json.dumps([f.__dict__ for f in findings], indent=2, ensure_ascii=False), encoding="utf-8")

    threshold = severity_rank(args.fail_on)
    return 1 if any(severity_rank(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
