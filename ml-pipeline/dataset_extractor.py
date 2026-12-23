#!/usr/bin/env python3
"""
KestrelWard ML Pipeline — Extrator de Datasets Anonimizados (LGPD) para RAG e Fine-Tuning de LM.

Converte logs OCSF `.jsonl` em dois artefatos prontos para IA defensiva (Blue Team):
  1. `rag_security_chunks.jsonl`: documentos estruturados para bases vetoriais (RAG).
  2. `lm_finetune_alpaca.jsonl`: pares instrução/entrada/saída para Fine-Tuning de modelos defensivos.

Rótulo (Etapa 2):
  - Cada registro carrega `label` (`attack_sim_authorized` quando o evento veio de uma simulação de
    ataque autorizada e verificada via `engagement.is_authorized_test`, senão `unlabeled`) — o
    ground-truth do dataset supervisionado. O rótulo não é usado como feature (evita vazamento).

Privacidade (LGPD):
  - Substitui IPs reais por HMAC-SHA256 truncado com salt configurável (`KESTRELWARD_ANON_SALT`).
  - Executa segunda passagem de anonimização sobre e-mails, CPFs e possíveis tokens reais.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
CPF_RE = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")


def anonymize_ip(ip_address: str, salt: bytes) -> str:
    if not ip_address:
        return "ip_unknown"
    digest = hmac.new(salt, ip_address.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return f"ip_{digest}"


def scrub_text(text: str) -> str:
    cleaned = JWT_RE.sub("[REDACTED_LGPD]", text)
    cleaned = EMAIL_RE.sub("[REDACTED_LGPD]", cleaned)
    cleaned = CPF_RE.sub("[REDACTED_LGPD]", cleaned)
    return cleaned


def build_datasets(input_path: Path, output_dir: Path, salt_str: str) -> dict[str, int]:
    """Processa logs OCSF e gera arquivos anonimizados para RAG e Fine-Tuning."""
    salt = salt_str.encode("utf-8")
    output_dir.mkdir(parents=True, exist_ok=True)

    rag_path = output_dir / "rag_security_chunks.jsonl"
    finetune_path = output_dir / "lm_finetune_alpaca.jsonl"

    if not input_path.is_file():
        rag_path.write_text("", encoding="utf-8")
        finetune_path.write_text("", encoding="utf-8")
        return {"processed_events": 0, "rag_chunks": 0, "finetune_examples": 0, "skipped_findings": 0}

    processed = 0
    rag_count = 0
    ft_count = 0
    skipped_findings = 0

    with (
        input_path.open("r", encoding="utf-8") as src,
        rag_path.open("w", encoding="utf-8") as rag_out,
        finetune_path.open("w", encoding="utf-8") as ft_out,
    ):
        for line in src:
            line = line.strip()
            if not line:
                continue
            try:
                evt: dict[str, Any] = json.loads(line)
            except json.JSONDecodeError:
                continue

            # Alertas de alta fidelidade (OCSF Detection Finding, class_uid 2004) são DERIVADOS de um evento de tráfego
            # (Etapa 9) ou vêm de uma chamada de saída sem features de requisição (Etapa 11, egress). Entrar no dataset
            # duplicaria o incidente e poluiria o treino com vetores zerados.
            if int(evt.get("class_uid", 0) or 0) == 2004:
                skipped_findings += 1
                continue

            processed += 1
            ip_hash = anonymize_ip(str((evt.get("src_endpoint") or {}).get("ip", "")), salt)
            req = evt.get("http_request") or {}
            resp = evt.get("http_response") or {}
            finding = evt.get("finding_info") or {}
            ml = evt.get("ml_features") or {}
            # Etapa 2: rótulo (ground-truth) derivado do bloco de engajamento verificado.
            engagement = evt.get("engagement") or {}
            is_authorized_test = bool(engagement.get("is_authorized_test", False))
            engagement_id = engagement.get("engagement_id")
            dataset_label = "attack_sim_authorized" if is_authorized_test else "unlabeled"

            method = str(req.get("http_method", "GET"))
            path = scrub_text(str(req.get("url_path", "/")))
            query = scrub_text(str(req.get("query_sanitized", "")))
            action = str(evt.get("action", "Allowed"))
            severity = str(evt.get("severity", "Informational"))
            mitre = str(finding.get("mitre_attack_id", "N/A"))
            rule_id = str(finding.get("rule_id", "NONE"))
            status_code = int(resp.get("code", 200))

            rag_chunk = {
                "id": evt.get("event_id"),
                "environment": evt.get("environment", "SEC"),
                "timestamp": evt.get("time_iso"),
                "source_actor_hash": ip_hash,
                "mitre_attack_id": mitre,
                "severity": severity,
                "action": action,
                "label": dataset_label,
                "engagement_id": engagement_id,
                "is_authorized_test": is_authorized_test,
                "ml_features": ml,
                "text": (
                    f"Evento OCSF [{severity}] em {evt.get('environment', 'SEC')}: ator anonimizado {ip_hash} "
                    f"enviou {method} {path}{query} -> HTTP {status_code} ({action}). "
                    f"Regra: {rule_id}, MITRE ATT&CK: {mitre}, entropia={ml.get('url_entropy')}, "
                    f"special_char_ratio={ml.get('special_char_ratio')}, rpm={ml.get('requests_per_minute_by_ip')}, "
                    f"canary_triggered={ml.get('is_canary_triggered')}."
                ),
            }
            rag_out.write(json.dumps(rag_chunk, ensure_ascii=False) + "\n")
            rag_count += 1

            # Apenas eventos com achado ou anomalia alimentam o dataset supervisionado de Blue Team
            if finding or int(ml.get("is_canary_triggered", 0)) == 1:
                recommended_response = (
                    "Bloquear imediatamente com HTTP 403, manter contenção temporária do ator e escalar incidente P1 "
                    "pois houve reuso confirmado de Canary Credential (0% falso positivo)."
                    if action == "Blocked"
                    else "Manter Goal Displacement ativo monitorando eventual reuso da Canary Credential emitida "
                    "e correlacionar próximas requisições do mesmo ator anonimizado."
                )

                ft_example = {
                    "label": dataset_label,
                    "is_authorized_test": is_authorized_test,
                    "instruction": (
                        "Atue como analista SOC Blue Team do KestrelWard. Classifique o evento OCSF anonimizado, "
                        "indique a técnica MITRE ATT&CK e recomende a ação defensiva."
                    ),
                    "input": json.dumps(
                        {
                            "actor_hash": ip_hash,
                            "method": method,
                            "path": path,
                            "query": query,
                            "http_status": status_code,
                            "rule_id": rule_id,
                            "ml_features": ml,
                        },
                        ensure_ascii=False,
                    ),
                    "output": (
                        f"Severidade: {severity} | Ação: {action} | MITRE ATT&CK: {mitre}. "
                        f"Recomendação defensiva: {recommended_response}"
                    ),
                }
                ft_out.write(json.dumps(ft_example, ensure_ascii=False) + "\n")
                ft_count += 1

    return {
        "processed_events": processed,
        "rag_chunks": rag_count,
        "finetune_examples": ft_count,
        "skipped_findings": skipped_findings,
    }


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Extrai datasets anonimizados (LGPD) para RAG e Fine-Tuning.")
    parser.add_argument("--input", type=Path, default=repo_root / "logs" / "kestrelward-ocsf.jsonl")
    parser.add_argument("--output-dir", type=Path, default=repo_root / "ml-pipeline" / "datasets")
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    salt = os.environ.get("KESTRELWARD_ANON_SALT", "kestrelward-local-dev-salt-change-in-prod")
    stats = build_datasets(args.input, args.output_dir, salt)
    print(json.dumps(stats, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
