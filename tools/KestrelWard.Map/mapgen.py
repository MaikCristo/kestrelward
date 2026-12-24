"""
KestrelWard.Map — gerador do mapa do sistema + gate anti-drift.

Gera `docs/SYSTEM-MAP.md` a partir do código-fonte (via `extractors`). O arquivo é **gerado** — não se edita à mão.
O modo `--check` regenera em memória e compara com o versionado; sai != 0 se divergirem (para ser um gate de CI: se
alguém mudar o código sem regenerar o mapa, a CI falha). É isto que impede o mapa de apodrecer e virar mentira.

Uso:
    python mapgen.py            # escreve docs/SYSTEM-MAP.md
    python mapgen.py --check    # falha se o mapa versionado estiver desatualizado
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import extractors as ex

OUTPUT_REL = "docs/SYSTEM-MAP.md"


def _norm(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _yn(v: bool) -> str:
    return "sim" if v else "não"


def render(root: Path) -> str:
    signals = ex.abuse_signals(root)
    codes = ex.signal_code_index(root)
    opts = ex.options(root)
    ocsf = ex.ocsf_fields(root)
    families = ex.catalog_families(root)
    comps = ex.components(root)

    L: list[str] = []
    L.append("# Mapa do sistema — KestrelWard (GERADO)")
    L.append("")
    L.append("> **Arquivo gerado por `tools/KestrelWard.Map/mapgen.py` — não edite à mão.** Para atualizar: rode")
    L.append("> `python tools/KestrelWard.Map/mapgen.py`. A CI roda `--check` e falha se este mapa divergir do código")
    L.append("> (anti-drift). A fonte da verdade é sempre o código; este mapa é um índice dos fatos transversais.")
    L.append("")
    L.append("Conteúdo: [Componentes](#componentes) · [Sinais de abuso](#sinais-de-abuso) · "
             "[Índice de códigos KW-*](#índice-de-códigos-kw) · [Opções](#opções-de-configuração) · "
             "[Campos OCSF](#campos-ocsf) · [Catálogo de assinaturas](#catálogo-de-assinaturas)")
    L.append("")

    # Componentes
    L.append("## Componentes")
    L.append("")
    L.append("| Projeto | TFM | Versão | Referências de projeto | Pacotes |")
    L.append("|---------|-----|--------|------------------------|---------|")
    for c in comps:
        prefs = ", ".join(c["project_references"]) or "—"
        pkgs = ", ".join(c["package_references"]) or "—"
        L.append(f"| `{c['project']}` | {c['target_framework'] or '—'} | {c['version'] or '—'} | {prefs} | {pkgs} |")
    L.append("")

    # Sinais de abuso (metadados completos)
    L.append("## Sinais de abuso")
    L.append("")
    L.append(f"{len(signals)} sinais `AbuseSignal` (auth/API/L7/workload). "
             "`bloqueia?` = `MayBlock` (conta para bloquear a requisição e pontua o ator); "
             "`só alerta?` = `AlertOnly` (não pontua ninguém — ator é a vítima ou um coletivo).")
    L.append("")
    L.append("| Id | Sev | Bloqueia? | Só alerta? | CWE | MITRE | Título |")
    L.append("|----|-----|-----------|------------|-----|-------|--------|")
    for s in signals:
        L.append(f"| `{s['id']}` | {s['severity']} | {_yn(s['may_block'])} | {_yn(s['alert_only'])} | "
                 f"{s['cwe']} | {s['mitre']} | {s['title']} |")
    L.append("")

    # Índice de códigos KW-*
    L.append("## Índice de códigos KW-*")
    L.append("")
    L.append("Todos os códigos `KW-*` por família de prefixo (inclui os que não são `AbuseSignal`: validação de "
             "regras, upload, resposta, canary, assinaturas do catálogo, etc.).")
    L.append("")
    L.append("| Família | Qtde | Fontes |")
    L.append("|---------|------|--------|")
    for prefix, data in codes.items():
        srcs = ", ".join(f"`{s}`" for s in data["sources"][:4])
        if len(data["sources"]) > 4:
            srcs += f" (+{len(data['sources']) - 4})"
        L.append(f"| `{prefix}-*` | {data['count']} | {srcs} |")
    L.append("")

    # Opções
    L.append("## Opções de configuração")
    L.append("")
    for c in opts:
        section = f" — seção `{c['section']}`" if c["section"] else ""
        L.append(f"### `{c['class']}`{section}")
        L.append(f"<sub>`{c['source']}`</sub>")
        L.append("")
        if not c["properties"]:
            L.append("_(sem propriedades públicas detectadas)_")
            L.append("")
            continue
        L.append("| Opção | Tipo | Default |")
        L.append("|-------|------|---------|")
        for p in c["properties"]:
            default = f"`{p['default']}`" if p["default"] else "—"
            L.append(f"| `{p['name']}` | `{p['type']}` | {default} |")
        L.append("")

    # OCSF
    L.append("## Campos OCSF")
    L.append("")
    L.append(f"{len(ocsf)} campos (`JsonPropertyName`) emitidos na telemetria OCSF.")
    L.append("")
    L.append("| Campo JSON | Tipo C# | Propriedade | Fonte |")
    L.append("|------------|---------|-------------|-------|")
    for f in ocsf:
        L.append(f"| `{f['json']}` | `{f['type']}` | `{f['property']}` | `{f['source']}` |")
    L.append("")

    # Catálogo
    L.append("## Catálogo de assinaturas")
    L.append("")
    total_rules = sum(fam["rules"] for fam in families)
    L.append(f"{len(families)} famílias, {total_rules} regras. O motor recusa carregar família com "
             "`status` != `approved` (portão da Etapa 13).")
    L.append("")
    L.append("| Família | Categoria | OWASP | CWE | MITRE | Sev | Alvo | Regras | Status |")
    L.append("|---------|-----------|-------|-----|-------|-----|------|--------|--------|")
    for fam in families:
        L.append(f"| `{fam['family']}` | {fam['category']} | {fam['owasp']} | {fam['cwe']} | {fam['mitre']} | "
                 f"{fam['severity']} | {fam['target']} | {fam['rules']} | {fam['status']} |")
    L.append("")

    return "\n".join(L) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gera/verifica o mapa do sistema do KestrelWard.")
    parser.add_argument("--check", action="store_true",
                        help="Não escreve; falha se o mapa versionado estiver desatualizado.")
    args = parser.parse_args(argv)

    root = ex.repo_root()
    generated = render(root)
    out_path = root / OUTPUT_REL

    if args.check:
        if not out_path.exists():
            print(f"[DRIFT] {OUTPUT_REL} não existe. Rode: python tools/KestrelWard.Map/mapgen.py", file=sys.stderr)
            return 1
        current = _norm(out_path.read_text(encoding="utf-8"))
        if current != _norm(generated):
            print(f"[DRIFT] {OUTPUT_REL} está desatualizado em relação ao código. "
                  "Rode: python tools/KestrelWard.Map/mapgen.py e faça commit.", file=sys.stderr)
            return 1
        print(f"[OK] {OUTPUT_REL} está em dia com o código.")
        return 0

    out_path.parent.mkdir(parents=True, exist_ok=True)
    # newline='\n' explícito: determinístico e sem tradução para CRLF no Windows.
    with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(generated)
    print(f"[OK] {OUTPUT_REL} gerado ({generated.count(chr(10))} linhas).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
