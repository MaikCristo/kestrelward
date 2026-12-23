#!/usr/bin/env python3
"""
KestrelWard.McpServer — Servidor MCP (Model Context Protocol) em Python para conectar
agentes Blue Team (Claude Code / Google Antigravity) aos logs OCSF do KestrelWard e ao Jira.

Ferramentas expostas via MCP (todas exigem um token de capacidade — ver auth.py):
  - get_recent_ocsf_events       [read]  consulta eventos OCSF (.jsonl) com filtros.
  - summarize_attack_telemetry   [read]  sumariza técnicas MITRE ATT&CK, IPs ativos e métricas ML.
  - list_canary_breaches         [read]  lista alertas críticos de reuso de Canary Credentials.
  - recommend_defensive_rule     [read]  sugere regras defensivas mapeadas para MITRE ATT&CK.
  - create_jira_security_ticket  [write] cria (ou simula) ticket de incidente no Jira Cloud.

Autenticação (Etapa 6): cada ferramenta recebe `auth_token` e exige o escopo correspondente
(`read`/`write`). Secure-by-default (fail-closed) — ver `auth.py`. Defina `KESTRELWARD_MCP_TOKEN`
(operador) e/ou `KESTRELWARD_MCP_READONLY_TOKEN`, ou `KESTRELWARD_MCP_ALLOW_INSECURE=1` para uso local.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from auth import READ, WRITE, enforce, get_authenticator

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


# Etapa 9: alertas de alta fidelidade são eventos OCSF Detection Finding (class_uid 2004) DERIVADOS de um evento de
# tráfego (class_uid 4002). Contá-los junto com o tráfego duplicaria cada incidente.
DETECTION_FINDING_CLASS_UID = 2004


def _is_alert(evt: dict[str, Any]) -> bool:
    return int(evt.get("class_uid", 0) or 0) == DETECTION_FINDING_CLASS_UID


def get_recent_ocsf_events(
    limit: int = 20,
    min_severity: int = 1,
    action_filter: str = "",
    log_file: str = "",
    auth_token: str = "",
) -> dict[str, Any]:
    """Lê os eventos mais recentes do log OCSF (.jsonl) aplicando filtros de severidade e ação. Requer escopo `read`."""
    guard = enforce(auth_token, READ, "get_recent_ocsf_events")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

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


def summarize_attack_telemetry(log_file: str = "", auth_token: str = "") -> dict[str, Any]:
    """Gera um panorama executivo e técnico das técnicas MITRE ATT&CK, ações e anomalias ML. Requer escopo `read`."""
    guard = enforce(auth_token, READ, "summarize_attack_telemetry")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    path = Path(log_file) if log_file else DEFAULT_OCSF_LOG
    all_events = _load_ocsf_events(path)
    alerts = [e for e in all_events if _is_alert(e)]
    events = [e for e in all_events if not _is_alert(e)]

    actions = Counter(str(e.get("action", "Unknown")) for e in events)
    response_actions = Counter(
        str((e.get("response") or {}).get("action")) for e in events if (e.get("response") or {}).get("action")
    )
    severities = Counter(str(e.get("severity", "Informational")) for e in events)
    auth_signals: Counter[str] = Counter(
        str(sig) for e in events for sig in ((e.get("auth_abuse") or {}).get("signals") or [])
    )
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
        "high_fidelity_alerts": len(alerts),
        "response_actions": dict(response_actions),
        "auth_abuse_signals": dict(auth_signals),
        "canary_triggered_events": canary_triggers,
        "average_url_entropy": avg_entropy,
        "actions": dict(actions),
        "severities": dict(severities),
        "top_mitre_techniques": mitre_counts.most_common(10),
        "top_source_ips": source_ips.most_common(10),
    }


def list_canary_breaches(log_file: str = "", auth_token: str = "") -> dict[str, Any]:
    """Lista todas as confirmações críticas de reuso de Canary Credentials (HTTP 403). Requer escopo `read`."""
    guard = enforce(auth_token, READ, "list_canary_breaches")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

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
        # Só o ciclo de Canary Credential (reuso + contenção de IP). Bloqueios do motor de resposta (bloco "response")
        # e alertas derivados (class_uid 2004) têm ferramenta própria: list_high_fidelity_alerts.
        if not _is_alert(evt)
        and "response" not in evt
        and (int(evt.get("severity_id", 0)) >= 5 or evt.get("action") == "Blocked")
    ]

    return {"total_breaches": len(breaches), "breaches": breaches}


def list_high_fidelity_alerts(log_file: str = "", limit: int = 50, auth_token: str = "") -> dict[str, Any]:
    """Lista os alertas de alta fidelidade do motor de resposta (OCSF class_uid 2004): ator, regra, pontuação,
    ação (bloqueio/contenção) e se foi aplicada ou só simulada (Monitor). Requer escopo `read`."""
    guard = enforce(auth_token, READ, "list_high_fidelity_alerts")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    path = Path(log_file) if log_file else DEFAULT_OCSF_LOG
    alerts = [e for e in _load_ocsf_events(path) if _is_alert(e)]
    clamped_limit = max(1, min(limit, 200))

    return {
        "total_alerts": len(alerts),
        "alerts": [
            {
                "event_id": evt.get("event_id"),
                "time_iso": evt.get("time_iso"),
                "source_ip": (evt.get("src_endpoint") or {}).get("ip"),
                "rule_id": (evt.get("finding_info") or {}).get("rule_id"),
                "title": (evt.get("finding_info") or {}).get("title"),
                "severity": evt.get("severity"),
                "response": evt.get("response"),
                "signatures": (evt.get("detection") or {}).get("signatures"),
                "cwes": (evt.get("detection") or {}).get("cwes"),
                "auth_abuse": evt.get("auth_abuse"),
                "is_authorized_test": (evt.get("engagement") or {}).get("is_authorized_test"),
            }
            for evt in alerts[-clamped_limit:]
        ],
    }


def list_auth_abuse_events(log_file: str = "", signal: str = "", limit: int = 50, auth_token: str = "") -> dict[str, Any]:
    """Etapa 10: lista eventos de abuso de autenticação/API (força bruta, credential stuffing, JWT forjado, replay de
    token, sessão usada de várias origens, enumeração/BOLA), com contagem por sinal e por IP. Filtra por `signal`
    (ex.: KW-AUTH-BRUTEFORCE). Nunca há conta, senha ou token em claro: só `account_ref` pseudônimo. Requer escopo `read`."""
    guard = enforce(auth_token, READ, "list_auth_abuse_events")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    path = Path(log_file) if log_file else DEFAULT_OCSF_LOG
    wanted = signal.strip().upper()
    events = [
        e
        for e in _load_ocsf_events(path)
        if not _is_alert(e)
        and (e.get("auth_abuse") or {}).get("signals")
        and (not wanted or wanted in (e.get("auth_abuse") or {}).get("signals", []))
    ]
    by_signal: Counter[str] = Counter(str(s) for e in events for s in e["auth_abuse"]["signals"])
    by_ip: Counter[str] = Counter(str((e.get("src_endpoint") or {}).get("ip")) for e in events)
    login_failures = sum(1 for e in events if e["auth_abuse"].get("login_outcome") == "failure")
    clamped_limit = max(1, min(limit, 200))

    return {
        "total_events": len(events),
        "by_signal": dict(by_signal),
        "top_source_ips": by_ip.most_common(10),
        "login_failures": login_failures,
        "events": [
            {
                "event_id": evt.get("event_id"),
                "time_iso": evt.get("time_iso"),
                "source_ip": (evt.get("src_endpoint") or {}).get("ip"),
                "path": (evt.get("http_request") or {}).get("url_path"),
                "action": evt.get("action"),
                "signals": evt["auth_abuse"].get("signals"),
                "cwes": evt["auth_abuse"].get("cwes"),
                "login_outcome": evt["auth_abuse"].get("login_outcome"),
                "account_ref": evt["auth_abuse"].get("account_ref"),
                "jwt_alg": evt["auth_abuse"].get("jwt_alg"),
                "response": evt.get("response"),
                "is_authorized_test": (evt.get("engagement") or {}).get("is_authorized_test"),
            }
            for evt in events[-clamped_limit:]
        ],
    }


def create_jira_security_ticket(
    summary: str,
    description: str,
    severity: str = "High",
    mitre_attack_id: str = "T1078",
    dry_run: bool = True,
    auth_token: str = "",
) -> dict[str, Any]:
    """
    Cria um incidente de segurança no Jira Cloud via REST API v3 usando credenciais de ambiente
    (`JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`, `JIRA_PROJECT_KEY`). Requer escopo `write`.
    """
    guard = enforce(auth_token, WRITE, "create_jira_security_ticket")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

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


def recommend_defensive_rule(mitre_attack_id: str, auth_token: str = "") -> dict[str, Any]:
    """Retorna recomendações de endurecimento defensivo mapeadas para técnicas MITRE ATT&CK. Requer escopo `read`."""
    guard = enforce(auth_token, READ, "recommend_defensive_rule")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    catalog = {
        "T1552.001": {
            "technique": "Unsecured Credentials: Credentials In Files",
            "action": "Manter rotas isca /.env e /api/v1/admin/debug-tokens ativas, bloquear dotfiles no proxy reverso e auditar segredos com Gitleaks no CI/CD.",
        },
        "T1078": {
            "technique": "Valid Accounts / Canary Credential Reuse",
            "action": "Ativar BlockIpOnCanaryReuse=true, revogar sessões paralelas do IP atacante e abrir ticket P1 no Jira via Blue Team.",
        },
        "T1110": {
            "technique": "Brute Force (força bruta / credential stuffing / password spraying)",
            "action": "Ligar KestrelWard:Response:Mode=Enforce com AuthAbuse:LoginPaths corretos, exigir MFA, aplicar rate limit por conta no backend e monitorar KW-AUTH-BRUTEFORCE-SUCCESS (possível conta comprometida: forçar troca de senha e revogar sessões).",
        },
        "T1550.001": {
            "technique": "Use Alternate Authentication Material: Application Access Token",
            "action": "Encurtar a validade do access token, rotacionar refresh tokens, vincular token ao cliente (DPoP/mTLS) e revogar a sessão quando KW-AUTH-TOKEN-MULTI-ORIGIN ou KW-AUTH-TOKEN-REPLAY disparar.",
        },
        "T1606": {
            "technique": "Forge Web Credentials (JWT forjado)",
            "action": "Fixar os algoritmos aceitos no validador (nunca 'none'), configurar AuthAbuse:ExpectedJwtAlgorithms, ignorar jku/x5u/jwk do cabeçalho e validar kid contra uma lista fechada.",
        },
        "T1190": {
            "technique": "Exploit Public-Facing Application",
            "action": "Revisar eventos com url_entropy > 4.2 e special_char_ratio > 0.20, re-treinar modelo ONNX IsolationForest e reforçar validação de entrada.",
        },
    }
    key = mitre_attack_id if mitre_attack_id in catalog else mitre_attack_id.split(".")[0]
    return catalog.get(
        key,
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

    # Etapa 6: inicializa a autenticação e anuncia o modo no stderr (stdout é do protocolo MCP).
    auth = get_authenticator()
    print(
        json.dumps({"component": "kestrelward-mcp", "event": "startup", "auth_mode": auth.mode}, ensure_ascii=False),
        file=sys.stderr,
        flush=True,
    )
    if auth.mode == "insecure":
        print(
            "[KestrelWard.McpServer] AVISO: autenticação DESABILITADA (KESTRELWARD_MCP_ALLOW_INSECURE). "
            "Use apenas em ambiente local confiável.",
            file=sys.stderr,
            flush=True,
        )
    elif auth.mode == "locked":
        print(
            "[KestrelWard.McpServer] AVISO: nenhum token configurado — servidor em modo fail-closed; "
            f"todas as ferramentas negarão acesso até definir KESTRELWARD_MCP_TOKEN.",
            file=sys.stderr,
            flush=True,
        )

    server = FastMCP("KestrelWard-SOC-MCP")
    server.tool()(get_recent_ocsf_events)
    server.tool()(summarize_attack_telemetry)
    server.tool()(list_canary_breaches)
    server.tool()(list_high_fidelity_alerts)
    server.tool()(list_auth_abuse_events)
    server.tool()(create_jira_security_ticket)
    server.tool()(recommend_defensive_rule)
    return server


if __name__ == "__main__":
    mcp_server = build_mcp_server()
    mcp_server.run()
