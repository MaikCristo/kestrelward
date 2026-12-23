#!/usr/bin/env python3
"""
KestrelWard CLI — Central de Observabilidade, Evolução ML, Postura de Segurança e Relatórios.

Comandos para times de Engenharia, SegInfo e Decisão:
  - logs:      inspeciona eventos OCSF (.jsonl) com filtros de severidade, ação e MITRE ATT&CK.
  - ml-status: exibe a curva de evolução do modelo IsolationForest/ONNX (training_history.jsonl).
  - ml-registry: linhagem de modelos (MLOps): versões, qual está em produção, deriva (PSI) e aprovação humana.
  - report:    gera relatório executivo e técnico (Markdown/JSON) com rotas visadas e plano de correção.
  - posture:   executa checagem passiva e não-destrutiva de postura HTTP OWASP (headers + canary) sob ScopeGuard.
  - validate-rules: lint estrutural de pré-voo do YAML de Canary Traps (complementa o validador autoritativo do Core).
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def cmd_logs(args: argparse.Namespace) -> int:
    events = _load_jsonl(args.input)
    if not events:
        print(f"Nenhum evento OCSF encontrado em '{args.input}'.")
        return 0

    filtered = [
        e
        for e in events
        if int(e.get("severity_id", 1)) >= args.min_severity
        and (not args.action or str(e.get("action", "")).lower() == args.action.lower())
    ][-args.limit :]

    print(f"=== KestrelWard OCSF Logs ({len(filtered)} de {len(events)} eventos) | Fonte: {args.input} ===")
    print(f"{'TIMESTAMP (UTC)':<22} {'SEV':<13} {'ACTION':<11} {'MITRE':<10} {'HTTP':<4} {'ENTROPY':<7} {'PATH'}")
    print("-" * 105)
    sev_map = {1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical", 6: "Fatal"}
    for e in filtered:
        ts = str(e.get("time_iso", ""))[:19].replace("T", " ")
        sev = str(e.get("severity") or sev_map.get(int(e.get("severity_id", 1)), "Informational"))
        act = str(e.get("action", "Allowed"))
        mitre = str((e.get("finding_info") or {}).get("mitre_attack_id") or "-")
        code = str((e.get("http_response") or {}).get("code", "-"))
        ent = f"{float((e.get('ml_features') or {}).get('url_entropy', 0.0)):.2f}"
        path = str((e.get("http_request") or {}).get("url_path", "/"))
        print(f"{ts:<22} {sev:<13} {act:<11} {mitre:<10} {code:<4} {ent:<7} {path}")
    return 0


def cmd_ml_status(args: argparse.Namespace) -> int:
    history = _load_jsonl(args.history)
    if not history:
        print(
            f"Nenhum histórico de treino encontrado em '{args.history}'.\n"
            "Execute: python ml-pipeline/train_anomaly_detector.py --input logs/kestrelward-ocsf.jsonl"
        )
        return 0

    print(f"=== Evolução do Modelo ML KestrelWard (IsolationForest -> ONNX) | {len(history)} ciclo(s) ===")
    print(f"{'CICLO':<6} {'DATA (UTC)':<20} {'REAIS':<7} {'CANARY':<7} {'NORMAL':<8} {'ANOMALIA':<9} {'GAP':<8} {'DELTA_GAP'}")
    print("-" * 92)
    prev_gap: float | None = None
    for idx, row in enumerate(history, start=1):
        ts = str(row.get("timestamp_utc", ""))[:19].replace("T", " ")
        real = int(row.get("real_ocsf_samples", 0))
        canaries = int(row.get("canary_samples", 0))
        norm = float(row.get("normal_score_mean", 0.0))
        anom = float(row.get("anomaly_score_mean", 0.0))
        gap = float(row.get("separation_gap", 0.0))
        delta_str = "baseline" if prev_gap is None else f"{gap - prev_gap:+.4f}"
        prev_gap = gap
        print(f"#{idx:<5} {ts:<20} {real:<7} {canaries:<7} {norm:<8.4f} {anom:<9.4f} {gap:<8.4f} {delta_str}")
    return 0


def cmd_ml_registry(args: argparse.Namespace) -> int:
    """Mostra a linhagem de modelos (MLOps, Etapa 14): versões, qual está em produção, deriva e recomendação."""
    path = args.registry
    if not path.is_file():
        print(
            f"Nenhum registro de modelos em '{path}'.\n"
            "Execute: python ml-pipeline/retrain_job.py --input logs/kestrelward-ocsf.jsonl"
        )
        return 0
    doc = json.loads(path.read_text(encoding="utf-8"))
    versions = doc.get("versions", [])
    prod = next((v for v in versions if v.get("status") == "production"), None)
    print(f"=== Registro de Modelos KestrelWard (MLOps) | {len(versions)} versão(ões) ===")
    print(f"Produção vigente: {'v' + str(prod['version']) if prod else '(nenhuma — aguardando aprovação humana)'}")
    print(f"{'VERSÃO':<8} {'STATUS':<12} {'TREINADO (UTC)':<21} {'REAIS':<7} {'GAP':<8} {'DERIVA':<13} {'FINGERPRINT'}")
    print("-" * 92)
    for v in versions:
        drift = (v.get("drift") or {}).get("overall_level", "-")
        gap = (v.get("metrics") or {}).get("separation_gap", 0.0)
        real = (v.get("sample_counts") or {}).get("real", 0)
        ts = str(v.get("trained_at", ""))[:19].replace("T", " ")
        print(f"v{str(v.get('version')):<7} {v.get('status',''):<12} {ts:<21} {real:<7} {gap:<8.4f} "
              f"{drift:<13} {str(v.get('data_fingerprint',''))[:12]}")
    cand = [v for v in versions if v.get("status") == "candidate"]
    if cand:
        print(f"\n{len(cand)} candidato(s) aguardando aprovação humana. Promova com: "
              "python ml-pipeline/promote_model.py promote ...")
        print("A produção NÃO muda sozinha: a troca exige token Ed25519 de um aprovador humano.")
    return 0


def _remediation_for_mitre(mitre_id: str) -> str:
    guidance = {
        "T1552.001": "Auditar segredos com KestrelWard.CodeGuard/Gitleaks, bloquear dotfiles no proxy e manter Canary Traps `/.env` e `/api/v1/admin/debug-tokens` ativas.",
        "T1078": "Manter `DetectionMode=Enforce` e `BlockIpOnCanaryReuse=true`; revisar controles de autenticação e rotação de Refresh Tokens (OWASP ASVS V2/V3).",
        "T1190": "Aplicar validação estrita de entrada/parametrização SQL, rate limiting e evoluir modelo ONNX com os logs de alta entropia capturados.",
    }
    return guidance.get(
        mitre_id,
        "Revisar telemetria OCSF associada, adicionar regra defensiva em `rules/attack-patterns/` e validar no `KestrelWard.CodeGuard`.",
    )


def cmd_report(args: argparse.Namespace) -> int:
    events = _load_jsonl(args.input)
    history = _load_jsonl(args.history)
    codeguard_data: dict[str, Any] | None = None
    if args.codeguard_json and args.codeguard_json.is_file():
        codeguard_data = json.loads(args.codeguard_json.read_text(encoding="utf-8"))

    actions = Counter(str(e.get("action", "Allowed")) for e in events)
    mitre_counts: Counter[str] = Counter()
    path_counts: Counter[str] = Counter()
    canary_breaches = 0
    would_block = 0

    for e in events:
        finding = e.get("finding_info") or {}
        if finding.get("mitre_attack_id"):
            mitre_counts[str(finding["mitre_attack_id"])] += 1
        req_path = str((e.get("http_request") or {}).get("url_path", "/"))
        if finding or e.get("action") in ("Deceived", "Blocked", "WouldBlock"):
            path_counts[req_path] += 1
        if e.get("action") == "Blocked":
            canary_breaches += 1
        elif e.get("action") == "WouldBlock":
            would_block += 1

    latest_ml = history[-1] if history else None
    report_obj = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "ocsf_source": str(args.input),
        "summary": {
            "total_events": len(events),
            "actions": dict(actions),
            "confirmed_canary_blocks_403": canary_breaches,
            "audit_only_would_block": would_block,
            "top_targeted_paths": path_counts.most_common(10),
            "top_mitre_techniques": mitre_counts.most_common(10),
        },
        "ml_latest_cycle": latest_ml,
        "codeguard_sast_summary": codeguard_data.get("summary") if codeguard_data else None,
        "remediation_plan": [
            {"mitre_attack_id": m, "occurrences": count, "recommendation": _remediation_for_mitre(m)}
            for m, count in mitre_counts.most_common(10)
        ],
    }

    if args.format == "json":
        rendered = json.dumps(report_obj, indent=2, ensure_ascii=False)
    else:
        lines = [
            "# Relatório de Segurança e Postura — KestrelWard",
            "",
            f"- **Gerado em (UTC):** `{report_obj['generated_at_utc']}`",
            f"- **Total de eventos OCSF analisados:** `{len(events)}`",
            f"- **Rotas isca acionadas (`Deceived`):** `{actions.get('Deceived', 0)}`",
            f"- **Invasores bloqueados (`Blocked` — HTTP 403):** `{canary_breaches}`",
            f"- **Eventos em modo baseline (`WouldBlock` — AuditOnly):** `{would_block}`",
            "",
            "## Rotas Mais Visadas",
        ]
        if path_counts:
            for p, c in path_counts.most_common(10):
                lines.append(f"- `{p}` — **{c}** evento(s) de segurança")
        else:
            lines.append("- Nenhum evento suspeito registrado no período.")

        lines.extend(["", "## Técnicas MITRE ATT&CK & Plano de Correção (Engenharia)"])
        if mitre_counts:
            for m, c in mitre_counts.most_common(10):
                lines.append(f"- **`{m}` ({c}x):** {_remediation_for_mitre(m)}")
        else:
            lines.append("- Nenhuma técnica maliciosa detectada.")

        if latest_ml:
            lines.extend(
                [
                    "",
                    "## Evolução da Machine Learning (IsolationForest → ONNX)",
                    f"- **Amostras reais OCSF:** `{latest_ml.get('real_ocsf_samples')}` | **Canaries:** `{latest_ml.get('canary_samples')}`",
                    f"- **Separation Gap (Normal vs. Anomalia):** `{latest_ml.get('separation_gap')}`",
                ]
            )

        if codeguard_data:
            s = codeguard_data.get("summary", {})
            lines.extend(
                [
                    "",
                    "## Análise Estática Pré-Commit (`KestrelWard.CodeGuard`)",
                    f"- **Arquivos escaneados:** `{s.get('files_scanned', 0)}` | **Achados:** `{s.get('total_findings', 0)}`",
                ]
            )

        rendered = "\n".join(lines) + "\n"

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
        print(f"[OK] Relatório salvo em: {args.output}")
    else:
        print(rendered)
    return 0


def cmd_posture(args: argparse.Namespace) -> int:
    """Checagem passiva e não-destrutiva de postura HTTP OWASP estritamente sob ScopeGuard."""
    sys.path.insert(0, str(REPO_ROOT / "tools" / "KestrelWard.Adversary"))
    from scope_guard import KillSwitchTriggeredError, ScopeGuard, ScopeViolationError

    kill_switches = [REPO_ROOT / "KILL_SWITCH", REPO_ROOT / "tools" / "KestrelWard.Adversary" / "KILL_SWITCH"]
    try:
        guard = ScopeGuard(args.allowlist, kill_switches, max_rps_override=2.0)
        base_url = guard.validate_target_url(args.target)
        guard.assert_kill_switch_clear()
        guard.wait_for_rate_limit()
    except (ScopeViolationError, KillSwitchTriggeredError) as exc:
        print(f"[BLOQUEADO] {exc}", file=sys.stderr)
        return 3

    req = Request(f"{base_url}/", method="GET", headers={"User-Agent": "KestrelWard-PostureCheck/0.1"})
    try:
        with urlopen(req, timeout=5.0) as resp:
            status = resp.status
            headers = {k.lower(): v for k, v in resp.headers.items()}
    except HTTPError as err:
        status = err.code
        headers = {k.lower(): v for k, v in err.headers.items()}
    except URLError as exc:
        print(f"[ERRO] Não foi possível conectar a {base_url}: {exc}", file=sys.stderr)
        return 1

    checks = [
        ("X-Content-Type-Options: nosniff", headers.get("x-content-type-options", "").lower() == "nosniff"),
        ("X-Frame-Options (DENY/SAMEORIGIN)", headers.get("x-frame-options", "").upper() in ("DENY", "SAMEORIGIN")),
        ("Content-Security-Policy presente", "content-security-policy" in headers),
        ("Server header sem exposição de Kestrel/versão", "kestrel" not in headers.get("server", "").lower()),
    ]

    print(f"=== KestrelWard Posture Check (Passivo / Não-Destrutivo) -> {base_url} (HTTP {status}) ===")
    failures = 0
    for label, ok in checks:
        tag = "PASS" if ok else "WARN"
        if not ok:
            failures += 1
        print(f"  [{tag}] {label}")
    return 0 if failures == 0 else 1


_MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def cmd_validate_rules(args: argparse.Namespace) -> int:
    """Lint estrutural de pré-voo do catálogo de Canary Traps (YAML), para CI/pré-deploy.

    NÃO é o validador autoritativo — esse é o `CanaryRuleValidator` em KestrelWard.Core, que roda no
    startup da aplicação. Este comando é um atalho leve (subconjunto de checagens) para pegar erros
    grosseiros antes do deploy sem precisar subir o .NET.
    """
    try:
        import yaml  # PyYAML (opcional)
    except ImportError:
        print(
            "[ERRO] PyYAML não está instalado. Instale com 'pip install pyyaml' para usar o lint de pré-voo, "
            "ou confie no validador autoritativo do KestrelWard.Core (executado no startup).",
            file=sys.stderr,
        )
        return 2

    if not args.file.is_file():
        print(f"[ERRO] arquivo de regras não encontrado: {args.file}", file=sys.stderr)
        return 2

    try:
        doc = yaml.safe_load(args.file.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        print(f"[ERRO] YAML inválido em {args.file}: {exc}", file=sys.stderr)
        return 2

    rules = doc.get("rules") or []
    findings: list[tuple[str, str, str, str]] = []  # (severity, code, rule_id, message)
    seen_ids: dict[str, int] = {}

    def err(rid, code, msg):
        findings.append(("ERRO", code, rid, msg))

    def warn(rid, code, msg):
        findings.append(("AVISO", code, rid, msg))

    for idx, rule in enumerate(rules):
        rid = str(rule.get("id") or f"<índice {idx}>")
        if not rule.get("id"):
            err(rid, "KW-RULEVAL-EMPTY-ID", "regra sem 'id'.")
        elif rule["id"] in seen_ids:
            err(rid, "KW-RULEVAL-DUP-ID", f"'id' duplicado (já no índice {seen_ids[rule['id']]}).")
        else:
            seen_ids[rule["id"]] = idx

        paths = rule.get("paths") or []
        if not paths:
            err(rid, "KW-RULEVAL-NO-PATHS", "regra sem 'paths'; nunca será acionada.")
        for p in paths:
            if not isinstance(p, str) or not p.startswith("/"):
                err(rid, "KW-RULEVAL-BAD-PATH", f"caminho '{p}' deve começar com '/'.")
            elif "*" in p and not p.endswith("/*"):
                err(rid, "KW-RULEVAL-BAD-PATH", f"curinga inválido em '{p}' (só sufixo '/*').")

        body = rule.get("response_body") or ""
        if "{{CANARY_TOKEN}}" not in body:
            err(rid, "KW-RULEVAL-NO-CANARY",
                "'response_body' sem {{CANARY_TOKEN}}: sem credencial isca rastreável, o reuso não é bloqueado.")

        status = int(rule.get("status_code", 200))
        if not 200 <= status <= 299:
            warn(rid, "KW-RULEVAL-STATUS", f"'status_code' {status} não é 2xx (isca menos crível).")

        mitre = str(rule.get("mitre_attack_id") or "")
        if not _MITRE_RE.match(mitre):
            warn(rid, "KW-RULEVAL-MITRE", f"'mitre_attack_id' ausente/mal formatado: '{mitre}'.")

    errors = sum(1 for f in findings if f[0] == "ERRO")
    warns = sum(1 for f in findings if f[0] == "AVISO")

    print(f"=== KestrelWard — Lint de pré-voo de Canary Traps ({len(rules)} regra(s)) | {args.file} ===")
    if not findings:
        print("  [OK] nenhum problema estrutural encontrado.")
    for sev, code, rid, msg in findings:
        print(f"  [{sev}] {code} regra '{rid}': {msg}")
    print(f"--- {errors} erro(s), {warns} aviso(s) ---")
    return 1 if errors > 0 else 0


def cmd_signatures(args: argparse.Namespace) -> int:
    """Relatório de cobertura do catálogo de assinaturas (Etapa 8): famílias, paranoia, OWASP, CWE e MITRE.

    Lê os YAML do catálogo embutido (`src/KestrelWard.Core/Detection/Catalog/*.yaml`) ou de `--dir`.
    Só leitura/contagem — a validação autoritativa (regex NonBacktracking, auto-teste de cada regra) é do
    `SignatureCatalog` no KestrelWard.Core e dos testes .NET.
    """
    try:
        import yaml  # PyYAML (opcional)
    except ImportError:
        print("[ERRO] PyYAML não está instalado ('pip install pyyaml').", file=sys.stderr)
        return 2

    files = sorted(args.dir.glob("*.yaml"))
    if not files:
        print(f"[ERRO] nenhum catálogo YAML em {args.dir}", file=sys.stderr)
        return 2

    rows = []
    totals = Counter()
    owasp, cwes, mitre = Counter(), Counter(), Counter()
    for f in files:
        doc = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        rules = doc.get("rules") or []
        pl = Counter(int(r.get("pl", 1)) for r in rules)
        kinds = Counter("regex" if r.get("regex") else "phrase" for r in rules)
        rows.append((doc.get("family"), doc.get("category"), doc.get("owasp"), doc.get("cwe"), doc.get("mitre"),
                     len(rules), pl[1], pl[2] + pl[3] + pl[4], kinds["regex"]))
        totals.update({"rules": len(rules), "pl1": pl[1], "regex": kinds["regex"]})
        for r in rules:
            owasp[r.get("owasp") or doc.get("owasp")] += 1
            cwes[r.get("cwe") or doc.get("cwe")] += 1
            mitre[r.get("mitre") or doc.get("mitre")] += 1

    if args.format == "json":
        print(json.dumps({
            "totals": dict(totals), "families": [dict(zip(
                ("family", "category", "owasp", "cwe", "mitre", "rules", "pl1", "pl2plus", "regex"), r)) for r in rows],
            "owasp": dict(owasp), "cwe": dict(cwes), "mitre": dict(mitre)}, indent=2, ensure_ascii=False))
        return 0

    print(f"# Catálogo de assinaturas KestrelWard — {totals['rules']} regras "
          f"({totals['pl1']} em paranoia 1; {totals['regex']} regex NonBacktracking)\n")
    print("| Família | Categoria | OWASP | CWE | MITRE | Regras | PL1 | PL2+ |")
    print("|---|---|---|---|---|---:|---:|---:|")
    for fam, cat, ow, cwe, mi, n, p1, p2, _ in sorted(rows, key=lambda r: -r[5]):
        print(f"| `{fam}` | {cat} | {ow} | {cwe} | {mi} | {n} | {p1} | {p2} |")
    print(f"\nOWASP Top 10 cobertas: {', '.join(sorted(k for k in owasp if k))}")
    print(f"CWEs distintos: {len([k for k in cwes if k])} · técnicas MITRE distintas: {len([k for k in mitre if k])}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kestrelward",
        description="KestrelWard CLI — Observabilidade OCSF, Evolução ML, Postura e Relatórios.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_logs = sub.add_parser("logs", help="Visualiza eventos OCSF (.jsonl) filtrados.")
    p_logs.add_argument("--input", type=Path, default=REPO_ROOT / "logs" / "kestrelward-ocsf.jsonl")
    p_logs.add_argument("--min-severity", type=int, default=1)
    p_logs.add_argument("--action", default="")
    p_logs.add_argument("--limit", type=int, default=30)
    p_logs.set_defaults(func=cmd_logs)

    p_ml = sub.add_parser("ml-status", help="Exibe histórico quantitativo de evolução da ML (ONNX).")
    p_ml.add_argument("--history", type=Path, default=REPO_ROOT / "ml-pipeline" / "models" / "training_history.jsonl")
    p_ml.set_defaults(func=cmd_ml_status)

    p_reg = sub.add_parser("ml-registry", help="Linhagem de modelos (MLOps): versões, produção, deriva, aprovação.")
    p_reg.add_argument("--registry", type=Path, default=REPO_ROOT / "ml-pipeline" / "models" / "registry.json")
    p_reg.set_defaults(func=cmd_ml_registry)

    p_rep = sub.add_parser("report", help="Gera relatório executivo/técnico com recomendações OWASP/MITRE.")
    p_rep.add_argument("--input", type=Path, default=REPO_ROOT / "logs" / "kestrelward-ocsf.jsonl")
    p_rep.add_argument("--history", type=Path, default=REPO_ROOT / "ml-pipeline" / "models" / "training_history.jsonl")
    p_rep.add_argument("--codeguard-json", type=Path, default=None)
    p_rep.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_rep.add_argument("--output", type=Path, default=None)
    p_rep.set_defaults(func=cmd_report)

    p_pos = sub.add_parser("posture", help="Checagem passiva de postura HTTP OWASP (somente alvos autorizados).")
    p_pos.add_argument("--target", default="http://localhost:8080")
    p_pos.add_argument("--allowlist", type=Path, default=REPO_ROOT / ".authorized-targets.json")
    p_pos.set_defaults(func=cmd_posture)

    p_val = sub.add_parser("validate-rules", help="Lint estrutural de pré-voo do YAML de Canary Traps (CI/pré-deploy).")
    p_val.add_argument("--file", type=Path, default=REPO_ROOT / "rules" / "attack-patterns" / "default-canary-rules.yaml")
    p_val.set_defaults(func=cmd_validate_rules)

    p_sig = sub.add_parser("signatures", help="Relatório de cobertura do catálogo de assinaturas (OWASP/CWE/MITRE).")
    p_sig.add_argument("--dir", type=Path, default=REPO_ROOT / "src" / "KestrelWard.Core" / "Detection" / "Catalog")
    p_sig.add_argument("--format", choices=("md", "json"), default="md")
    p_sig.set_defaults(func=cmd_signatures)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
