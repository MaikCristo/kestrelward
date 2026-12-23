"""Job de threat-intel do KestrelWard (Etapa 13) — agnóstico de nuvem.

É um CLI simples: qualquer agendador roda (`Cloud Scheduler` + `Cloud Run Job` no GCP, `EventBridge` + `Fargate` na
AWS, `Container Apps Job` no Azure, ou `cron`/`systemd timer` on-prem). Faz:

    puxar feeds  ->  normalizar  ->  armazenar (JSONL encadeado por hash)  ->  PROPOR regras (inertes)

Não aplica nada. A promoção é um passo humano separado (`intel_promote.py`). Offline por padrão; `--live` toca a rede.

Exemplo:
    python intel_job.py run --store intel/intel.jsonl --proposals proposals --json-out summary.json
    python intel_job.py run --live --feeds cisa-kev mitre-attack --store intel/intel.jsonl
    python intel_job.py verify --store intel/intel.jsonl
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from intel_feeds import FEEDS, load_all
from intel_store import IntelStore
from intel_propose import build_proposals, render_signature_yaml

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
except Exception:  # noqa: BLE001
    pass


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def run(feeds, live: bool, store_path: str, proposals_dir: str | None) -> dict:
    records, warnings = load_all(feeds, live=live)

    store = IntelStore(store_path)
    ingest = store.append(records)

    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": "live" if live else "fixture",
        "feeds": feeds or list(FEEDS.keys()),
        "records_loaded": len(records),
        "ingest": ingest,
        "warnings": warnings,
        "proposals": {"signatures": 0, "reputation": 0, "coverage": 0, "skipped": 0},
    }

    # Propõe a partir da ÚLTIMA versão de cada indicador conhecido (não só os desta rodada).
    ps = build_proposals(store.latest_records())
    summary["proposals"] = {
        "signatures": len(ps.signatures),
        "reputation": len(ps.reputation),
        "coverage": len(ps.coverage),
        "skipped": ps.skipped,
    }

    if proposals_dir:
        pdir = Path(proposals_dir)
        (pdir / "signatures").mkdir(parents=True, exist_ok=True)
        (pdir / "reputation").mkdir(parents=True, exist_ok=True)
        stamp = _today()

        if ps.signatures:
            yaml_text = render_signature_yaml(ps.signatures, generated_at=stamp)
            sig_path = pdir / "signatures" / f"KW-SIG-INTEL-{stamp}.yaml"
            sig_path.write_text(yaml_text, encoding="utf-8")
            summary["signature_proposal_file"] = str(sig_path)

        if ps.reputation:
            rep = {
                "status": "proposed",
                "generated_at": stamp,
                "note": "Lista de reputação PROPOSTA; inerte até aprovação humana. Alimentaria a pontuação por ator (Etapa 9).",
                "indicators": [
                    {"indicator": r.indicator, "kind": r.kind, "classification": r.classification,
                     "provenance": r.provenance}
                    for r in ps.reputation
                ],
            }
            rep_path = pdir / "reputation" / f"intel-reputation-{stamp}.json"
            rep_path.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
            summary["reputation_proposal_file"] = str(rep_path)

        manifest = {
            "generated_at": summary["generated_at"],
            "mode": summary["mode"],
            "counts": summary["proposals"],
            "review_checklist": [
                "Confirmar que cada frase proposta é um indicador real e não gera falso-positivo em tráfego legítimo.",
                "Validar anti-ReDoS: frases são substrings literais (pl), não regex sem timeout.",
                "Conferir a proveniência (fonte/URL/data) de cada item.",
                "Para reputação: confirmar que os IPs/hosts não são de infraestrutura legítima do cliente.",
                "Promover só via intel_promote.py (assinatura humana) ou PR revisado. NUNCA auto-aplicar.",
            ],
            "coverage_notes": [{"ident": c.ident, "source": c.source, "message": c.message} for c in ps.coverage],
        }
        (pdir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        summary["manifest_file"] = str(pdir / "manifest.json")

    return summary


def _cmd_run(args: argparse.Namespace) -> int:
    summary = run(args.feeds, args.live, args.store, args.proposals)
    out = json.dumps(summary, indent=2, ensure_ascii=False)
    if args.json_out:
        Path(args.json_out).write_text(out, encoding="utf-8")
    print(out)
    if summary["warnings"]:
        print(f"\n{len(summary['warnings'])} aviso(s) — feeds pulados/falhos não derrubam o job.", file=sys.stderr)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    problems = IntelStore(args.store).verify_chain()
    if problems:
        print("cadeia de integridade QUEBRADA:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    print("cadeia íntegra.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Job de threat-intel do KestrelWard (detecta e PROPÕE; nunca aplica).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="Puxa feeds, armazena e gera propostas.")
    r.add_argument("--feeds", nargs="+", choices=list(FEEDS.keys()), default=None,
                   help="Feeds a usar (padrão: todos).")
    r.add_argument("--live", action="store_true", help="Puxa da rede pública (padrão: fixtures offline).")
    r.add_argument("--store", required=True, help="Caminho do JSONL da base de conhecimento.")
    r.add_argument("--proposals", default=None, help="Diretório onde escrever as propostas (opcional).")
    r.add_argument("--json-out", default=None, help="Grava o resumo JSON também neste arquivo.")
    r.set_defaults(func=_cmd_run)

    v = sub.add_parser("verify", help="Verifica a integridade (hash-chain) da base.")
    v.add_argument("--store", required=True)
    v.set_defaults(func=_cmd_verify)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
