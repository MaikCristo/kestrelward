"""Correlação de kill-chain do KestrelWard (Etapa 16).

Eventos OCSF isolados contam pouco; o valor está em ligar a sequência de um MESMO ator ao longo do tempo numa
narrativa de kill-chain:

    recon  ->  tentativa (assinatura/flood/abuso de auth)  ->  canary (mordeu a isca)  ->  reuso (credencial isca
    reutilizada = malicioso confirmado)  ->  contenção (a defesa agiu)

Isto é ANÁLISE sobre a telemetria já emitida (lote/quase-tempo-real), fora do hot-path. Não decide bloqueio — quem
contém é o motor (Etapa 9/11). A correlação produz CASOS e, quando a cadeia é significativa, um alerta de correlação
(`KW-CORR-KILLCHAIN`) para o humano/MCP/dashboard.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

# Estágios da kill-chain, em ordem. O "profundidade" de um caso = nº de estágios distintos observados.
STAGE_RECON = "recon"
STAGE_ATTEMPT = "attempt"
STAGE_CANARY = "canary"
STAGE_REUSE = "reuse"
STAGE_CONTAINMENT = "containment"
STAGE_ORDER = {STAGE_RECON: 1, STAGE_ATTEMPT: 2, STAGE_CANARY: 3, STAGE_REUSE: 4, STAGE_CONTAINMENT: 5}

# Prefixos de rule_id que indicam "só tentativa" (ataque tentado, não confirmado como malicioso).
_RECON_RULES = ("KW-SIG-RECON", "KW-SIG-SCANNER", "KW-SIG-OAST")
_ATTEMPT_PREFIXES = ("KW-SIG-", "KW-L7-", "KW-AUTH-", "KW-RESPONSE-L7-", "KW-RESPONSE-AUTH-")


def _rule_id(evt: dict) -> str:
    return str((evt.get("finding_info") or {}).get("rule_id") or "")


def _actor(evt: dict) -> str:
    return str((evt.get("src_endpoint") or {}).get("ip") or "desconhecido")


def _mitre(evt: dict) -> str:
    fi = evt.get("finding_info") or {}
    return str(fi.get("mitre_attack") or fi.get("mitre_attack_id") or "")


def _time_ms(evt: dict) -> int:
    t = evt.get("time")
    if isinstance(t, (int, float)):
        return int(t)
    iso = evt.get("time_iso")
    if isinstance(iso, str):
        try:
            return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000)
        except ValueError:
            return 0
    return 0


def classify_stage(evt: dict) -> str | None:
    """Mapeia um evento OCSF para um estágio da kill-chain (ou None se não se encaixa)."""
    rid = _rule_id(evt)
    action = str(evt.get("action") or "")
    fi = evt.get("finding_info") or {}
    ml = evt.get("ml_features") or {}

    # Contenção: o motor agiu sobre o ator.
    if action in ("contain_actor", "contained") or "ACTOR-CONTAINED" in rid or rid.startswith("KW-RESPONSE-CONTAINED"):
        return STAGE_CONTAINMENT

    # Reuso de credencial isca = malicioso confirmado (403/severidade máxima no ciclo de canary).
    if fi.get("canary_token_id") and (int(evt.get("severity_id", 0) or 0) >= 5 or action == "Blocked"):
        return STAGE_REUSE

    # Canary: mordeu a isca (trap acionada).
    if int(ml.get("is_canary_triggered", 0) or 0) == 1 or fi.get("canary_carrier"):
        return STAGE_CANARY

    # Recon antes de tentativa genérica.
    if rid.startswith(_RECON_RULES):
        return STAGE_RECON

    # Tentativa: assinatura/flood/abuso de auth.
    if rid.startswith(_ATTEMPT_PREFIXES):
        return STAGE_ATTEMPT

    return None


@dataclass
class KillChainCase:
    actor: str
    stages: list[str]                      # estágios distintos, em ordem de kill-chain
    depth: int
    first_seen_ms: int
    last_seen_ms: int
    techniques: list[str]
    rule_ids: list[str]
    event_count: int
    contained: bool
    max_severity: int
    significant: bool                      # vale um alerta de correlação?
    timeline: list[dict] = field(default_factory=list)

    def to_json(self) -> dict:
        d = asdict(self)
        d["first_seen_iso"] = _iso(self.first_seen_ms)
        d["last_seen_iso"] = _iso(self.last_seen_ms)
        d["duration_seconds"] = round(max(0, self.last_seen_ms - self.first_seen_ms) / 1000.0, 1)
        return d


def _iso(ms: int) -> str:
    if not ms:
        return ""
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_significant(stages: set[str], contained: bool) -> bool:
    # Significativo = confirmou malícia (reuso), a defesa agiu (contenção), ou a cadeia tem >=3 estágios.
    return STAGE_REUSE in stages or contained or len(stages) >= 3


def correlate(events: list[dict], max_timeline: int = 50) -> list[KillChainCase]:
    """Agrupa eventos por ator e reconstrói a kill-chain de cada um."""
    by_actor: dict[str, list[tuple[int, str, dict]]] = {}
    for evt in events:
        stage = classify_stage(evt)
        if stage is None:
            continue
        by_actor.setdefault(_actor(evt), []).append((_time_ms(evt), stage, evt))

    cases: list[KillChainCase] = []
    for actor, items in by_actor.items():
        items.sort(key=lambda x: x[0])
        stages_seen: dict[str, None] = {}
        techniques: dict[str, None] = {}
        rule_ids: dict[str, None] = {}
        timeline: list[dict] = []
        contained = False
        max_sev = 0
        for tms, stage, evt in items:
            stages_seen.setdefault(stage, None)
            if stage == STAGE_CONTAINMENT:
                contained = True
            mt = _mitre(evt)
            if mt:
                techniques.setdefault(mt, None)
            rid = _rule_id(evt)
            if rid:
                rule_ids.setdefault(rid, None)
            max_sev = max(max_sev, int(evt.get("severity_id", 0) or 0))
            if len(timeline) < max_timeline:
                timeline.append({"time_iso": _iso(tms), "stage": stage, "rule_id": rid,
                                 "path": (evt.get("http_request") or {}).get("url_path"), "mitre": mt})

        ordered = sorted(stages_seen.keys(), key=lambda s: STAGE_ORDER[s])
        cases.append(KillChainCase(
            actor=actor, stages=ordered, depth=len(ordered),
            first_seen_ms=items[0][0], last_seen_ms=items[-1][0],
            techniques=list(techniques.keys()), rule_ids=list(rule_ids.keys()),
            event_count=len(items), contained=contained, max_severity=max_sev,
            significant=_is_significant(set(stages_seen.keys()), contained), timeline=timeline))

    # Mais perigosos primeiro: significativos, maior profundidade, maior severidade.
    cases.sort(key=lambda c: (c.significant, c.depth, c.max_severity, c.event_count), reverse=True)
    return cases


def correlation_findings(cases: list[KillChainCase]) -> list[dict]:
    """Converte casos significativos em findings de correlação (`KW-CORR-KILLCHAIN`) para alerta/SIEM."""
    out = []
    for c in cases:
        if not c.significant:
            continue
        out.append({
            "rule_id": "KW-CORR-KILLCHAIN",
            "actor": c.actor,
            "stages": c.stages,
            "depth": c.depth,
            "techniques": c.techniques,
            "contained": c.contained,
            "max_severity": c.max_severity,
            "first_seen_iso": _iso(c.first_seen_ms),
            "last_seen_iso": _iso(c.last_seen_ms),
            "summary": _narrative(c),
        })
    return out


def _narrative(c: KillChainCase) -> str:
    label = {STAGE_RECON: "reconhecimento", STAGE_ATTEMPT: "tentativa de exploração",
             STAGE_CANARY: "mordeu a isca (canary)", STAGE_REUSE: "reuso de credencial isca (malícia confirmada)",
             STAGE_CONTAINMENT: "contido pelo motor"}
    chain = " → ".join(label[s] for s in c.stages)
    tail = "" if not c.contained else " A defesa conteve o ator."
    conf = "malícia CONFIRMADA" if STAGE_REUSE in c.stages else f"cadeia de {c.depth} estágio(s)"
    return f"Ator {c.actor}: {chain}. {conf}.{tail}"


def load_events(path: Path) -> list[dict]:
    events: list[dict] = []
    if not path.is_file():
        return events
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return events
