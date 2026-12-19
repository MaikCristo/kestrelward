#!/usr/bin/env python3
"""
KestrelWard.McpServer — Servidor MCP (Model Context Protocol) em Python para conectar
agentes Blue Team (Claude Code / Google Antigravity) aos logs OCSF do KestrelWard e ao Jira.

Ferramentas expostas via MCP:
  - get_recent_ocsf_events: consulta eventos OCSF (.jsonl) com filtros de severidade e ação.
  - summarize_attack_telemetry: sumariza técnicas MITRE ATT&CK, IPs ativos e métricas ML.
  - list_canary_breaches: lista alertas críticos (severity_id >= 5) de reuso de Canary Credentials.
  - create_jira_security_ticket: cria (ou simula com dry_run=True) ticket de incidente no Jira Cloud.
  - recommend_defensive_rule: sugere regras defensivas YAML/WAF mapeadas para MITRE ATT&CK.
"""

from __future__ import annotations

import base64
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # pragma: no cover - permite inspeção/import sem pacote mcp instalado
    FastMCP = None  # type: ignore[assignment]


DEFAULT_OCSF_LOG = Path(
    os.environ.get(
        "KESTRELWARD_OCSF_LOG",
        str(Path(__file__).resolve().parents[2] / "logs" / "kestrelward-ocsf.jsonl"),
    )
)


def _load_ocsf_events(log_path: Path | None = None) -> list[dict[str, Any]]:
    path = log_path or DEFAULT_OCSF_LOG
    if not path.is_file():
        return []

    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def get_recent_ocsf_events(
    limit: int = 20,
    min_severity: int = 1,
    action_filter: str = "",
    log_file: str = "",
) -> dict[str, Any]:
    """Lê os eventos mais recentes do log OCSF (.jsonl) aplicando filtros de severidade e ação."""
    path = Path(log_file) if log_file else DEFAULT_OCSF_LOG
    events = _load_ocsf_events(path)

    filtered = [
        evt
        for evt in events
        if int(evt.get("severity_id", 1)) >= min_severity
        and (not action_filter or str(evt.get("action", "")).lower() == action_filter.lower())
    ]

    clamped_limit = max(1, min(limit, 200))
    return {
        "log_file": str(path),
        "total_matched": len(filtered),
        "events": filtered[-clamped_limit:],
    }


def summarize_attack_telemetry(log_file: str = "") -> dict[str, Any]:
    """Gera um panorama executivo e técnico das técnicas MITRE ATT&CK, ações e anomalias ML."""
    path = Path(log_file) if log_file else DEFAULT_OCSF_LOG
    events = _load_ocsf_events(path)

    actions = Counter(str(e.get("action", "Unknown")) for e in events)
    severities = Counter(str(e.get("severity", "Informational")) for e in events)
    mitre_counts: Counter[str] = Counter()
    source_ips: Counter[str] = Counter()
    canary_triggers = 0
    entropies: list[float] = []

    for evt in events:
        finding = evt.get("finding_info") or {}
        if finding.get("mitre_attack_id"):
            mitre_counts[str(finding["mitre_attack_id"])] += 1

        src_ip = (evt.get("src_endpoint") or {}).get("ip")
        if src_ip:
            source_ips[str(src_ip)] += 1

        ml = evt.get("ml_features") or {}
        if int(ml.get("is_canary_triggered", 0)) == 1:
            canary_triggers += 1
        if "url_entropy" in ml:
            entropies.append(float(ml["url_entropy"]))

    avg_entropy = round(sum(entropies) / len(entropies), 4) if entropies else 0.0

    return {
        "log_file": str(path),
        "total_events": len(events),
        "canary_triggered_events": canary_triggers,
        "average_url_entropy": avg_entropy,
        "actions": dict(actions),
        "severities": dict(severities),
        "top_mitre_techniques": mitre_counts.most_common(10),
        "top_source_ips": source_ips.most_common(10),
    }


def list_canary_breaches(log_file: str = "") -> dict[str, Any]:
    """Lista todas as confirmações críticas de reuso de Canary Credentials (HTTP 403)."""
    path = Path(log_file) if log_file else DEFAULT_OCSF_LOG
    events = _load_ocsf_events(path)

    breaches = [
        {
            "event_id": evt.get("event_id"),
            "time_iso": evt.get("time_iso"),
            "source_ip": (evt.get("src_endpoint") or {}).get("ip"),
            "path": (evt.get("http_request") or {}).get("url_path"),
            "rule_id": (evt.get("finding_info") or {}).get("rule_id"),
            "mitre_attack_id": (evt.get("finding_info") or {}).get("mitre_attack_id"),
            "canary_token_id": (evt.get("finding_info") or {}).get("canary_token_id"),
            "canary_carrier": (evt.get("finding_info") or {}).get("canary_carrier"),
        }
        for evt in events
        if int(evt.get("severity_id", 0)) >= 5 or evt.get("action") == "Blocked"
    ]

    return {"total_breaches": len(breaches), "breaches": breaches}


def create_jira_security_ticket(
    summary: str,
    description: str,
    severity: str = "High",
    mitre_attack_id: str = "T1078",
    dry_run: bool = True,
) -> dict[str, Any]:
    """
    Cria um incidente de segurança no Jira Cloud via REST API v3 usando credenciais de ambiente
    (`JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY`).
    """
    project_key = os.environ.get("JIRA_PROJECT_KEY", "SEC")
    priority_map = {"Critical": "Highest", "High": "High", "Medium": "Medium", "Low": "Low"}
    jira_priority = priority_map.get(severity, "High")

    payload = {
        "fields": {
            "project": {"key": project_key},
            "summary": f"[KestrelWard][{mitre_attack_id}] {summary}",
            "issuetype": {"name": "Bug"},
            "priority": {"name": jira_priority},
            "labels": ["kestrelward", "purple-team", mitre_attack_id.replace(".", "_")],
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [{"type": "text", "text": description}],
                    }
                ],
            },
        }
    }

    if dry_run:
        return {"status": "dry_run", "payload": payload}

    base_url = os.environ.get("JIRA_BASE_URL", "").rstrip("/")
    email = os.environ.get("JIRA_EMAIL", "")
    api_token = os.environ.get("JIRA_API_TOKEN", "")
    if not (base_url and email and api_token):
        return {
            "status": "error",
            "message": "Configure JIRA_BASE_URL, JIRA_EMAIL e JIRA_API_TOKEN no ambiente antes de usar dry_run=False.",
        }

    auth_b64 = base64.b64encode(f"{email}:{api_token}".encode("utf-8")).decode("ascii")
    req = Request(
        f"{base_url}/rest/api/3/issue",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Basic {auth_b64}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )

    try:
        with urlopen(req, timeout=10) as resp:
            created = json.loads(resp.read().decode("utf-8"))
            return {"status": "created", "issue_key": created.get("key"), "id": created.get("id")}
    except (HTTPError, URLError) as exc:
        return {"status": "error", "message": f"Falha ao criar ticket no Jira: {exc}"}


def recommend_defensive_rule(mitre_attack_id: str) -> dict[str, Any]:
    """Retorna recomendações de endurecimento defensivo mapeadas para técnicas MITRE ATT&CK."""
    catalog = {
        "T1552.001": {
            "technique": "Unsecured Credentials: Credentials In Files",
            "action": "Manter rotas isca /.env e /api/v1/admin/debug-tokens ativas, bloquear dotfiles no proxy reverso e auditar segredos com Gitleaks no CI/CD.",
        },
        "T1078": {
            "technique": "Valid Accounts / Canary Credential Reuse",
            "action": "Ativar BlockIpOnCanaryReuse=true, revogar sessões paralelas do IP atacante e abrir ticket P1 no Jira via Blue Team.",
        },
        "T1190": {
            "technique": "Exploit Public-Facing Application",
            "action": "Revisar eventos com url_entropy > 4.2 e special_char_ratio > 0.20, re-treinar modelo ONNX IsolationForest e reforçar validação de entrada.",
        },
    }
    return catalog.get(
        mitre_attack_id,
        {
            "technique": mitre_attack_id,
            "action": "Correlacionar logs OCSF recentes, ajustar limiares do MlFeatureExtractor e criar regra YAML dedicada em rules/attack-patterns/.",
        },
    )


def build_mcp_server() -> Any:
    """Constrói e registra as ferramentas no servidor FastMCP."""
    if FastMCP is None:
        raise RuntimeError(
            "O pacote 'mcp' não está instalado. Instale com: pip install -r tools/KestrelWard.McpServer/requirements.txt"
        )

    server = FastMCP("KestrelWard-SOC-MCP")
    server.tool()(get_recent_ocsf_events)
    server.tool()(summarize_attack_telemetry)
    server.tool()(list_canary_breaches)
    server.tool()(create_jira_security_ticket)
    server.tool()(recommend_defensive_rule)
    return server


if __name__ == "__main__":
    mcp_server = build_mcp_server()
    mcp_server.run()
