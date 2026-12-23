"""Configuração do assistente (Etapa 15). Nenhuma chave aqui — só o nome do provedor e políticas.

As chaves de API dos provedores externos vêm SÓ do ambiente (ver `llm_provider`). O padrão é seguro: provedor
`stub` (offline) e política de PII `block`. Em produção o operador escolhe `ollama` (local) ou um pago.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import pii_guard

_REPO = Path(__file__).resolve().parents[2]


@dataclass
class AnalystConfig:
    provider: str = "stub"
    model: str = ""
    pii_policy: str = pii_guard.POLICY_BLOCK
    top_k: int = 5
    ocsf_path: Path = _REPO / "logs" / "kestrelward-ocsf.jsonl"
    intel_path: Path = _REPO / "tools" / "KestrelWard.ThreatIntel" / "intel" / "intel.jsonl"
    catalog_dir: Path = _REPO / "src" / "KestrelWard.Core" / "Detection" / "Catalog"
    trace_path: Path = _REPO / "logs" / "analyst-trace.jsonl"

    @staticmethod
    def from_env() -> "AnalystConfig":
        return AnalystConfig(
            provider=os.environ.get("KW_ANALYST_PROVIDER", "stub"),
            model=os.environ.get("KW_ANALYST_MODEL", ""),
            pii_policy=os.environ.get("KW_ANALYST_PII_POLICY", pii_guard.POLICY_BLOCK),
        )
