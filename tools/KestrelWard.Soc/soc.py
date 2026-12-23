"""CLI do SOC do KestrelWard (Etapa 16): correlação kill-chain, dashboard estático e export para SIEM.

    python soc.py correlate --input logs/kestrelward-ocsf.jsonl
    python soc.py dashboard --input logs/kestrelward-ocsf.jsonl --out soc.html
    python soc.py export --siem splunk --input logs/kestrelward-ocsf.jsonl --out splunk.ndjson
    python soc.py export --siem loki --push        # envio OPT-IN; credenciais só do ambiente
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from correlate import correlate, correlation_findings, load_events
from dashboard import render
from siem_export import make_connector, CONNECTORS

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
except Exception:  # noqa: BLE001
    pass

_REPO = Path(__file__).resolve().parents[2]
_DEFAULT_LOG = _REPO / "logs" / "kestrelward-ocsf.jsonl"


def _cmd_correlate(args: argparse.Namespace) -> int:
    cases = correlate(load_events(args.input))
    findings = correlation_findings(cases)
    out = {"total_cases": len(cases), "significant": len(findings),
           "findings": findings, "cases": [c.to_json() for c in cases[:args.limit]]}
    text = json.dumps(out, indent=2, ensure_ascii=False)
    if args.json_out:
        Path(args.json_out).write_text(text, encoding="utf-8")
    print(text)
    return 0


def _cmd_dashboard(args: argparse.Namespace) -> int:
    events = load_events(args.input)
    cases = correlate(events)
    Path(args.out).write_text(render(events, cases), encoding="utf-8")
    print(f"dashboard escrito: {args.out} ({len(events)} eventos, {sum(1 for c in cases if c.significant)} caso(s) significativo(s))")
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    events = load_events(args.input)
    conn = make_connector(args.siem)
    if args.push:
        result = conn.push(events)
        print(json.dumps({"siem": conn.name, "events": len(events), "push": result}, ensure_ascii=False, indent=2))
        return 0 if result.get("status") in ("ok", "skipped") else 1
    payload = conn.format(events)
    if args.out:
        Path(args.out).write_text(payload, encoding="utf-8")
        print(f"export {conn.name}: {len(events)} evento(s) -> {args.out}")
    else:
        print(payload)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SOC do KestrelWard: correlação, dashboard e export SIEM.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("correlate", help="Reconstrói kill-chains por ator e lista casos significativos.")
    c.add_argument("--input", type=Path, default=_DEFAULT_LOG)
    c.add_argument("--limit", type=int, default=50)
    c.add_argument("--json-out", type=Path, default=None)
    c.set_defaults(func=_cmd_correlate)

    d = sub.add_parser("dashboard", help="Gera o dashboard SOC estático (HTML offline, auto-contido).")
    d.add_argument("--input", type=Path, default=_DEFAULT_LOG)
    d.add_argument("--out", type=Path, default=_REPO / "soc-dashboard.html")
    d.set_defaults(func=_cmd_dashboard)

    e = sub.add_parser("export", help="Exporta OCSF para um SIEM (formato; push é opt-in).")
    e.add_argument("--siem", required=True, choices=sorted(CONNECTORS))
    e.add_argument("--input", type=Path, default=_DEFAULT_LOG)
    e.add_argument("--out", type=Path, default=None)
    e.add_argument("--push", action="store_true", help="Envia ao SIEM (credenciais só do ambiente; recusa se faltarem).")
    e.set_defaults(func=_cmd_export)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
