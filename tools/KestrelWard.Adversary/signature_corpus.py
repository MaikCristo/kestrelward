"""
KestrelWard.Adversary — corpus de prova do catálogo de assinaturas (Etapa 8).

O arquivo `signature_corpus.json` lista payloads INERTES (sondas de leitura, sem efeito destrutivo), cada um
com a família de assinatura que o defensor DEVE detectar. O mesmo arquivo é usado:

  - offline, pelo teste .NET `SignatureCatalogTests.AdversaryProofCorpus_EveryProbeIsDetectedByItsFamily`;
  - ao vivo, pela técnica `signature_probe` do laço de agente, contra o SEC (escopo assinado + ScopeGuard);
  - na correlação `signature_proof.py`, que cruza o que foi enviado com o OCSF do defensor.

Cada requisição ao vivo recebe o marcador `kw_probe=<id>` na query para correlação exata no OCSF
(o marcador não contém PII e sobrevive à sanitização da query).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CORPUS_PATH = Path(__file__).with_name("signature_corpus.json")
PROBE_MARKER_PARAM = "kw_probe"


@dataclass(frozen=True)
class SignatureProbe:
    """Um payload do corpus e a família de assinatura que deve dispará-lo."""

    probe_id: str
    family: str
    path: str
    user_agent: str | None = None


def load_corpus(path: Path | str = DEFAULT_CORPUS_PATH) -> tuple[SignatureProbe, ...]:
    """Carrega e valida o corpus (ids únicos, caminhos relativos começando com '/')."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    probes: list[SignatureProbe] = []
    seen: set[str] = set()
    for raw in data["probes"]:
        probe = SignatureProbe(
            probe_id=str(raw["id"]),
            family=str(raw["family"]),
            path=str(raw["path"]),
            user_agent=raw.get("user_agent"),
        )
        if probe.probe_id in seen:
            raise ValueError(f"id de sonda duplicado no corpus: {probe.probe_id}")
        if not probe.path.startswith("/") or "://" in probe.path.split("?", 1)[0]:
            # Só caminhos relativos ao alvo autorizado — nunca URL absoluta (escopo é do ScopeGuard).
            raise ValueError(f"sonda {probe.probe_id}: path deve ser relativo e começar com '/'")
        seen.add(probe.probe_id)
        probes.append(probe)
    return tuple(probes)


def with_probe_marker(path: str, probe_id: str) -> str:
    """Anexa `kw_probe=<id>` à query para correlação exata com o OCSF do defensor."""
    sep = "&" if "?" in path else "?"
    return f"{path}{sep}{PROBE_MARKER_PARAM}={probe_id}"
