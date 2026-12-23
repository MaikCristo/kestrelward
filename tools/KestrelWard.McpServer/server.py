#!/usr/bin/env python3
"""
KestrelWard.McpServer — Servidor MCP (Model Context Protocol) em Python para conectar
agentes Blue Team (Claude Code / Google Antigravity) aos logs OCSF do KestrelWard e ao Jira.

Ferramentas expostas via MCP (todas exigem um token de capacidade — ver auth.py):
  - get_recent_ocsf_events       [read]  consulta eventos OCSF (.jsonl) com filtros.
  - summarize_attack_telemetry   [read]  sumariza técnicas MITRE ATT&CK, IPs ativos e métricas ML.
  - list_canary_breaches         [read]  lista alertas críticos de reuso de Canary Credentials.
  - list_kill_chains             [read]  correlaciona eventos por ator numa kill-chain (recon->...->contenção).
  - recommend_defensive_rule     [read]  sugere regras defensivas mapeadas para MITRE ATT&CK.
  - create_jira_security_ticket  [write] cria (ou simula) ticket de incidente no Jira Cloud.

Autenticação (Etapa 6): cada ferramenta recebe `auth_token` e exige o escopo correspondente
(`read`/`write`). Secure-by-default (fail-closed) — ver `auth.py`. Defina `KESTRELWARD_MCP_TOKEN`
(operador) e/ou `KESTRELWARD_MCP_READONLY_TOKEN`, ou `KESTRELWARD_MCP_ALLOW_INSECURE=1` para uso local.
"""

from __future__ import annotations

import base64
import hashlib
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


def list_workload_evidence(log_file: str = "", limit: int = 50, auth_token: str = "") -> dict[str, Any]:
    """Etapa 11: lista os alertas de workload comprometido (OCSF 2004 com regra KW-WORKLOAD-*): web shell, credencial
    isca reusada de dentro da rede, isca plantada saindo pelo egress e chamada ao serviço de metadados. Mostra se o app
    pediu contenção ao Responder (`containment_requested`, `request_id`). Quem decide e isola é o Responder; veja
    `summarize_containment_audit`. Requer escopo `read`."""
    guard = enforce(auth_token, READ, "list_workload_evidence")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    path = Path(log_file) if log_file else DEFAULT_OCSF_LOG
    events = [
        e
        for e in _load_ocsf_events(path)
        if _is_alert(e) and str((e.get("finding_info") or {}).get("rule_id", "")).startswith("KW-WORKLOAD-")
    ]
    by_signal: Counter[str] = Counter(str(e["finding_info"]["rule_id"]) for e in events)
    clamped_limit = max(1, min(limit, 200))
    return {
        "total_alerts": len(events),
        "by_signal": dict(by_signal),
        "containment_requested": sum(1 for e in events if (e.get("workload") or {}).get("containment_requested")),
        "alerts": [
            {
                "event_id": evt.get("event_id"),
                "time_iso": evt.get("time_iso"),
                "rule_id": evt["finding_info"].get("rule_id"),
                "title": evt["finding_info"].get("title"),
                "mitre_attack_id": evt["finding_info"].get("mitre_attack_id"),
                "source_ip": (evt.get("src_endpoint") or {}).get("ip"),
                "path": (evt.get("http_request") or {}).get("url_path"),
                "workload": evt.get("workload"),
            }
            for evt in events[-clamped_limit:]
        ],
    }


def _audit_chain(lines: list[str]) -> tuple[bool, int]:
    """Mesma regra do KestrelWard.Responder: cada linha carrega o SHA-256 dos bytes exatos da anterior."""
    prev, broken = "0" * 64, 0
    for n, raw in enumerate(lines, start=1):
        try:
            linked = json.loads(raw).get("prev_hash")
        except json.JSONDecodeError:
            linked = None
        if broken == 0 and linked != prev:
            broken = n
        prev = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return broken == 0, broken


def summarize_containment_audit(audit_file: str, auth_token: str = "") -> dict[str, Any]:
    """Etapa 11: resume a trilha de auditoria do KestrelWard.Responder (JSONL encadeado por hash): integridade da
    cadeia, contagem por evento, motivos de recusa (pedidos forjados, replay, fora da política) e o estado final de cada
    caso (isolado, desfeito, recusado, expirado). Requer escopo `read`."""
    guard = enforce(auth_token, READ, "summarize_containment_audit")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    path = Path(audit_file)
    if not audit_file or not path.is_file():
        return {"status": "not_found", "message": "Informe o caminho do arquivo de auditoria do Responder."}

    lines = [l for l in path.read_text(encoding="utf-8").split("\n") if l]
    valid, broken = _audit_chain(lines)
    entries = []
    for raw in lines:
        try:
            entries.append(json.loads(raw))
        except json.JSONDecodeError:
            continue

    by_event: Counter[str] = Counter(str(e.get("event")) for e in entries)
    rejections: Counter[str] = Counter(str(e.get("reason")) for e in entries if e.get("event") == "request_rejected")
    final_state = {
        "case_opened": "pending", "dry_run_planned": "dry_run_planned", "isolated": "isolated", "released": "released",
        "release_skipped_drift": "release_skipped_drift", "case_rejected": "rejected", "case_expired": "expired",
        "execution_refused": "refused", "isolation_failed": "failed", "plan_failed": "failed",
    }
    cases: dict[str, dict[str, Any]] = {}
    for e in entries:
        case_id, event = e.get("case_id"), e.get("event")
        if not case_id or event not in final_state:
            continue
        case = cases.setdefault(case_id, {"case_id": case_id, "opened_at": e.get("ts")})
        case["state"] = final_state[event]
        case["last_actor"] = e.get("actor")
        if e.get("reason"):
            case["reason"] = e.get("reason")
        if event == "isolated":
            case["target"] = (e.get("details") or {}).get("target")
    return {
        "chain_valid": valid,
        "first_broken_line": broken or None,
        "lines": len(lines),
        "by_event": dict(by_event),
        "rejection_reasons": dict(rejections),
        "approver_denied": by_event.get("approver_denied", 0),
        "cases": list(cases.values()),
    }


def list_l7_flood_events(log_file: str = "", signal: str = "", limit: int = 50, auth_token: str = "") -> dict[str, Any]:
    """Etapa 12: lista eventos de flood/abuso na camada 7 (rajada, flood sustentado, rota cara martelada, flood
    distribuído e surto global). Conta por sinal, por IP e por rota cara. Filtra por `signal` (ex.: KW-L7-BURST).
    NÃO é anti-DDoS: a borda só vê o tráfego que já chegou ao app. Requer escopo `read`."""
    guard = enforce(auth_token, READ, "list_l7_flood_events")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    path = Path(log_file) if log_file else DEFAULT_OCSF_LOG
    wanted = signal.strip().upper()
    events = [
        e
        for e in _load_ocsf_events(path)
        if (e.get("l7_flood") or {}).get("signals")
        and (not wanted or wanted in (e.get("l7_flood") or {}).get("signals", []))
    ]
    by_signal: Counter[str] = Counter(str(s) for e in events for s in e["l7_flood"]["signals"])
    by_ip: Counter[str] = Counter(str((e.get("src_endpoint") or {}).get("ip")) for e in events)
    by_route: Counter[str] = Counter(
        str(e["l7_flood"]["route"]) for e in events if (e.get("l7_flood") or {}).get("route")
    )
    contained = sum(1 for e in events if (e.get("response") or {}).get("action") in ("contain_actor", "contained"))
    clamped_limit = max(1, min(limit, 200))

    return {
        "total_events": len(events),
        "by_signal": dict(by_signal),
        "top_source_ips": by_ip.most_common(10),
        "top_expensive_routes": by_route.most_common(10),
        "contained_actor_events": contained,
        "events": [
            {
                "event_id": evt.get("event_id"),
                "time_iso": evt.get("time_iso"),
                "source_ip": (evt.get("src_endpoint") or {}).get("ip"),
                "path": (evt.get("http_request") or {}).get("url_path"),
                "action": evt.get("action"),
                "signals": evt["l7_flood"].get("signals"),
                "route": evt["l7_flood"].get("route"),
                "actor_requests_in_window": evt["l7_flood"].get("actor_requests_in_window"),
                "response": evt.get("response"),
                "is_authorized_test": (evt.get("engagement") or {}).get("is_authorized_test"),
            }
            for evt in events[-clamped_limit:]
        ],
    }


_RATE_LIMIT_PLATFORMS: dict[str, dict[str, str]] = {
    "cloudarmor": {
        "name": "Google Cloud Armor (GCP)",
        "rule": "Política de segurança com rate-based ban: `gcloud compute security-policies rules create 1000 "
                "--security-policy=<pol> --action=rate-based-ban --rate-limit-threshold-count=120 "
                "--rate-limit-threshold-interval-sec=10 --ban-duration-sec=300 --conform-action=allow "
                "--exceed-action=deny-429 --enforce-on-key=IP`. Para rota cara, acrescente "
                "`--expression=\"request.path.matches('/api/reports.*')\"`.",
    },
    "aws-waf": {
        "name": "AWS WAF (ALB/CloudFront)",
        "rule": "Rule do tipo RateBasedStatement com `AggregateKeyType=IP`, `Limit=1200` (janela de 5 min; mínimo 100), "
                "`Action=Block` (resposta 429 custom). Para rota cara, combine com um ByteMatchStatement no "
                "`UriPath`. Em escala volumétrica, use AWS Shield Advanced na borda.",
    },
    "azure-frontdoor": {
        "name": "Azure Front Door / Application Gateway WAF",
        "rule": "Custom rule `RateLimitRule` com `rateLimitThreshold=120`, `rateLimitDurationInMinutes=1`, "
                "matchCondition por `RemoteAddr`, `action=Block`. Para rota cara, adicione matchCondition "
                "`RequestUri Contains /api/reports`.",
    },
    "cloudflare": {
        "name": "Cloudflare",
        "rule": "Rate Limiting Rule: `(http.request.uri.path contains \"/api/reports\")` com characteristics por "
                "`ip.src`, `requests_per_period=120`, `period=10s`, `action=block` (ou managed_challenge).",
    },
    "nginx": {
        "name": "nginx (ingress / proxy reverso)",
        "rule": "`limit_req_zone $binary_remote_addr zone=kw:10m rate=12r/s;` e no location da rota cara "
                "`limit_req zone=kw burst=20 nodelay; limit_req_status 429;`. É mitigação na app; não substitui a borda de rede.",
    },
}


def recommend_rate_limit_rule(platform: str, auth_token: str = "") -> dict[str, Any]:
    """Etapa 12: sugere uma regra de rate limit para a borda de rede/CDN, a partir dos sinais de flood L7. Multi-nuvem:
    `cloudarmor` (GCP), `aws-waf`, `azure-frontdoor`, `cloudflare`, `nginx`. Sem argumento, lista as plataformas.
    Lembrete honesto: DDoS volumétrico se mitiga AQUI (rede/CDN), não na aplicação. Requer escopo `read`."""
    guard = enforce(auth_token, READ, "recommend_rate_limit_rule")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    key = platform.strip().lower()
    if not key or key not in _RATE_LIMIT_PLATFORMS:
        return {
            "platforms": sorted(_RATE_LIMIT_PLATFORMS),
            "note": "Informe uma plataforma. DDoS volumétrico mitiga-se na borda de rede/CDN, não na aplicação.",
        }

    entry = _RATE_LIMIT_PLATFORMS[key]
    return {
        "platform": key,
        "name": entry["name"],
        "recommendation": entry["rule"],
        "honest_note": "Ajuste o limiar ao seu tráfego real (medido em Monitor). Isto reduz abuso/flood L7; ataque "
                       "volumétrico de rede exige proteção dedicada (Shield, Cloud Armor adaptive, Cloudflare).",
    }


def list_intel_proposals(proposals_dir: str = "", limit: int = 50, auth_token: str = "") -> dict[str, Any]:
    """Etapa 13: lê as PROPOSTAS de regra geradas pelo job de threat-intel (`intel_job.py`) a partir de feeds públicos
    (CISA KEV, NVD, MITRE ATT&CK, abuse.ch, GreyNoise). Resume as assinaturas propostas (com proveniência), a lista de
    reputação proposta, as notas de cobertura e o checklist de revisão. Serve para um humano/LLM REVISAR — nada aqui é
    aplicado: o motor recusa `status: proposed` e a promoção exige assinatura humana. Requer escopo `read`."""
    guard = enforce(auth_token, READ, "list_intel_proposals")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    base = Path(proposals_dir) if proposals_dir else (
        Path(__file__).resolve().parents[1] / "KestrelWard.ThreatIntel" / "proposals"
    )
    if not base.exists():
        return {"status": "empty", "reason": f"diretório de propostas não encontrado: {base}",
                "note": "Rode intel_job.py run --proposals <dir> primeiro."}

    manifest_path = base / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    clamped = max(1, min(limit, 200))

    signatures: list[dict[str, Any]] = []
    for yml in sorted((base / "signatures").glob("*.yaml")) if (base / "signatures").exists() else []:
        text = yml.read_text(encoding="utf-8")
        status = next((ln.split(":", 1)[1].strip() for ln in text.splitlines()
                       if ln.strip().startswith("status:")), "approved")
        phrases = [ln.split("phrase:", 1)[1].split(",")[0].strip().strip("'")
                   for ln in text.splitlines() if "phrase:" in ln]
        signatures.append({"file": str(yml), "status": status, "phrases": phrases[:clamped],
                           "inert_until_approved": status.lower() != "approved"})

    reputation: list[dict[str, Any]] = []
    for rep in sorted((base / "reputation").glob("*.json")) if (base / "reputation").exists() else []:
        doc = json.loads(rep.read_text(encoding="utf-8"))
        reputation.append({"file": str(rep), "status": doc.get("status"),
                           "indicator_count": len(doc.get("indicators", [])),
                           "indicators": doc.get("indicators", [])[:clamped]})

    return {
        "proposals_dir": str(base),
        "generated_at": manifest.get("generated_at"),
        "mode": manifest.get("mode"),
        "counts": manifest.get("counts", {}),
        "signature_proposals": signatures,
        "reputation_proposals": reputation,
        "coverage_notes": (manifest.get("coverage_notes") or [])[:clamped],
        "review_checklist": manifest.get("review_checklist", []),
        "honest_note": "Propostas são INERTES: o motor recusa 'status: proposed' e a promoção exige assinatura "
                       "humana (Ed25519). Nada vindo da web se aplica sozinho.",
    }


def list_model_versions(registry_file: str = "", auth_token: str = "") -> dict[str, Any]:
    """Etapa 14 (MLOps): lista a linhagem de modelos do detector de anomalias a partir do registro
    (`ml-pipeline/models/registry.json`): versões, qual está em produção, deriva (PSI) de cada candidato vs. produção,
    métricas e candidatos aguardando aprovação humana. Serve para revisar a evolução do modelo — nada é promovido aqui:
    a troca da produção exige token Ed25519 de um aprovador humano. Requer escopo `read`."""
    guard = enforce(auth_token, READ, "list_model_versions")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    path = Path(registry_file) if registry_file else (
        Path(__file__).resolve().parents[1] / ".." / "ml-pipeline" / "models" / "registry.json"
    ).resolve()
    if not path.is_file():
        return {"status": "empty", "reason": f"registro de modelos não encontrado: {path}",
                "note": "Rode retrain_job.py primeiro."}

    doc = json.loads(path.read_text(encoding="utf-8"))
    versions = doc.get("versions", [])
    prod = next((v for v in versions if v.get("status") == "production"), None)
    candidates = [v for v in versions if v.get("status") == "candidate"]
    return {
        "total_versions": len(versions),
        "production_version": prod.get("version") if prod else None,
        "candidates_awaiting_approval": [v.get("version") for v in candidates],
        "versions": [
            {
                "version": v.get("version"),
                "status": v.get("status"),
                "trained_at": v.get("trained_at"),
                "real_samples": (v.get("sample_counts") or {}).get("real"),
                "separation_gap": (v.get("metrics") or {}).get("separation_gap"),
                "drift_level": (v.get("drift") or {}).get("overall_level"),
                "drift_max_psi": (v.get("drift") or {}).get("max_psi"),
                "data_fingerprint": v.get("data_fingerprint"),
                "promoted_at": v.get("promoted_at"),
            }
            for v in versions
        ],
        "honest_note": "A produção não muda sozinha: a promoção de um candidato exige token Ed25519 de um aprovador "
                       "humano. Deriva (PSI) é sinal para revisão, não gatilho de deploy.",
    }


def list_kill_chains(log_file: str = "", significant_only: bool = True, limit: int = 20,
                     auth_token: str = "") -> dict[str, Any]:
    """Etapa 16: correlaciona os eventos OCSF por ator numa kill-chain (recon -> tentativa -> canary -> reuso ->
    contenção) e lista os casos. `significant_only` traz só os casos com reuso confirmado, contenção ou cadeia >=3
    estágios. É ANÁLISE: não decide bloqueio (isso é do motor). Requer escopo `read`."""
    guard = enforce(auth_token, READ, "list_kill_chains")
    if not guard.granted:
        return {"status": "unauthorized", "reason": guard.reason}

    import sys as _sys
    soc_dir = str((Path(__file__).resolve().parents[1] / "KestrelWard.Soc"))
    if soc_dir not in _sys.path:
        _sys.path.insert(0, soc_dir)
    try:
        import correlate as _corr  # noqa: PLC0415
    except ImportError as ex:
        return {"status": "error", "reason": f"módulo de correlação indisponível: {ex}"}

    path = Path(log_file) if log_file else DEFAULT_OCSF_LOG
    cases = _corr.correlate(_corr.load_events(path))
    shown = [c for c in cases if c.significant] if significant_only else cases
    clamped = max(1, min(limit, 100))
    return {
        "total_cases": len(cases),
        "significant_cases": sum(1 for c in cases if c.significant),
        "findings": _corr.correlation_findings(cases),
        "cases": [c.to_json() for c in shown[:clamped]],
        "honest_note": "Correlação é análise sobre a telemetria; a contenção é do motor (Etapa 9/11), com humano no "
                       "controle. Reuso de credencial isca = malícia confirmada.",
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
            "action": "Manter rotas isca /.env e /api/v1/admin/debug-tokens ativas, bloquear dotfiles no proxy reverso e auditar segredos com Gitleaks no CI/CD. Se KW-WORKLOAD-EGRESS-CANARY disparar (isca plantada no workload saiu pelo egress), tratar o workload como comprometido: isolar pelo Responder e rotacionar TODOS os segredos reais montados nele.",
        },
        "T1552": {
            "technique": "Unsecured Credentials (isca reusada de dentro da rede)",
            "action": "KW-WORKLOAD-CANARY-INTERNAL indica um workload interno comprometido (movimento lateral): identificar o dono do IP, isolá-lo pelo Responder (Kubernetes/Docker resolvem o IP) e revisar a segmentação de rede.",
        },
        "T1552.005": {
            "technique": "Unsecured Credentials: Cloud Instance Metadata API",
            "action": "Ligar o guarda de egress (AddKestrelWardEgressGuard) em Enforce no cliente HTTP que busca URLs de usuários, exigir cabeçalho de metadados (IMDSv2/Metadata-Flavor), revogar o token da conta de serviço e reduzir as permissões IAM dela.",
        },
        "T1505.003": {
            "technique": "Server Software Component: Web Shell",
            "action": "Isolar a revisão/pod/contêiner pelo Responder, preservar a imagem e os logs para perícia, bloquear execução de scripts na pasta de uploads (servir uploads de um bucket, sem interpretador) e validar tipo de arquivo no upload.",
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
    server.tool()(list_workload_evidence)
    server.tool()(summarize_containment_audit)
    server.tool()(list_l7_flood_events)
    server.tool()(recommend_rate_limit_rule)
    server.tool()(list_intel_proposals)
    server.tool()(list_model_versions)
    server.tool()(list_kill_chains)
    server.tool()(create_jira_security_ticket)
    server.tool()(recommend_defensive_rule)
    return server


if __name__ == "__main__":
    mcp_server = build_mcp_server()
    mcp_server.run()
