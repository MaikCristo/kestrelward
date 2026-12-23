"""Proposta de regras a partir de threat-intel (Etapa 13) — determinística, SEM LLM, SEM auto-aplicar.

De cada `IntelRecord` tentamos derivar algo ACIONÁVEL para o KestrelWard, sempre como PROPOSTA que um humano revisa:

1. **Proposta de assinatura** (`KW-SIG-INTEL-*`, `status: proposed`): só quando há uma FRASE LITERAL concreta a casar
   (ex.: o caminho de uma URL de malware do URLhaus, como `/panel/gate.php`). Nunca inventamos o payload de um CVE a
   partir da descrição — isso seria chute. O arquivo sai no mesmo formato do catálogo, mas o Core se RECUSA a carregar
   `status: proposed` (o portão de aprovação humana vive no próprio motor).
2. **Proposta de reputação** (lista de IP/host de abuso): indicadores do GreyNoise/URLhaus que alimentariam a pontuação
   por ator (Etapa 9), também inertes até aprovação.
3. **Nota de cobertura**: para um CVE/técnica que não vira frase, dizemos a que família NOSSA ele se relaciona (via
   CWE) ou se a técnica MITRE já é coberta — isso vira contexto para o humano, não uma regra.

Toda proposta carrega proveniência (fonte, id, URL, data) para o revisor rastrear.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from intel_model import (
    IntelRecord, KIND_CVE, KIND_TECHNIQUE, KIND_IP, KIND_URL,
)

CATALOG_DIR = Path(__file__).resolve().parents[2] / "src" / "KestrelWard.Core" / "Detection" / "Catalog"

# Caminho suspeito: tem extensão executável/script conhecida, ou segmentos típicos de painel de C2/malware.
_SUSPICIOUS_EXT = re.compile(r"\.(php|asp|aspx|jsp|jspx|cgi|pl|py|sh|exe|dll|bin)(\?|$)", re.IGNORECASE)
_MIN_PATH_LEN = 4


def load_cwe_family_map(catalog_dir: Path = CATALOG_DIR) -> dict[str, dict]:
    """Lê o catálogo e devolve CWE -> {family, mitre}. Mantém o mapa em sincronia com o que já cobrimos."""
    out: dict[str, dict] = {}
    if not catalog_dir.exists():
        return out
    for f in sorted(catalog_dir.glob("*.yaml")):
        fam = cwe = mitre = None
        for line in f.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s.startswith("family:"):
                fam = s.split(":", 1)[1].strip()
            elif s.startswith("cwe:"):
                cwe = s.split(":", 1)[1].strip()
            elif s.startswith("mitre:"):
                mitre = s.split(":", 1)[1].strip()
            if s.startswith("rules:"):
                break
        if fam and cwe:
            out.setdefault(cwe, {"family": fam, "mitre": mitre})
    return out


def load_known_techniques(catalog_dir: Path = CATALOG_DIR) -> set[str]:
    techs: set[str] = set()
    for info in load_cwe_family_map(catalog_dir).values():
        if info.get("mitre"):
            techs.add(info["mitre"])
    return techs


@dataclass
class SignatureProposal:
    """Uma família de assinatura proposta (status: proposed)."""
    phrase: str
    target: str
    provenance: dict
    cwe: str | None = None
    mitre: str | None = None


@dataclass
class ReputationProposal:
    indicator: str
    kind: str          # 'ip' ou 'host'
    classification: str
    provenance: dict


@dataclass
class CoverageNote:
    ident: str
    source: str
    message: str


@dataclass
class ProposalSet:
    signatures: list[SignatureProposal] = field(default_factory=list)
    reputation: list[ReputationProposal] = field(default_factory=list)
    coverage: list[CoverageNote] = field(default_factory=list)
    skipped: int = 0

    def is_empty(self) -> bool:
        return not (self.signatures or self.reputation or self.coverage)


def _path_phrase_from_url(url: str) -> str | None:
    try:
        p = urlparse(url)
    except ValueError:
        return None
    path = (p.path or "").rstrip("/")
    if len(path) < _MIN_PATH_LEN:
        return None
    if _SUSPICIOUS_EXT.search(path):
        return path.lower()
    return None


def build_proposals(records: list[IntelRecord], catalog_dir: Path = CATALOG_DIR) -> ProposalSet:
    cwe_map = load_cwe_family_map(catalog_dir)
    known_tech = load_known_techniques(catalog_dir)
    ps = ProposalSet()
    seen_phrases: set[str] = set()
    seen_rep: set[str] = set()

    for r in records:
        prov = {"source": r.source, "ident": r.ident, "refs": list(r.refs),
                "published": r.published, "tags": list(r.tags)}

        if r.kind == KIND_URL:
            phrase = _path_phrase_from_url(r.ident)
            if phrase and phrase not in seen_phrases:
                seen_phrases.add(phrase)
                ps.signatures.append(SignatureProposal(
                    phrase=phrase, target="url", provenance=prov, cwe="CWE-506", mitre="T1505.003"))
            host = (r.extra or {}).get("host")
            if host and host not in seen_rep:
                seen_rep.add(host)
                ps.reputation.append(ReputationProposal(host, "host", "malware-distribution", prov))

        elif r.kind == KIND_IP:
            if r.ident not in seen_rep:
                seen_rep.add(r.ident)
                cls = next((t for t in r.tags if t in ("malicious", "benign", "unknown")), "malicious")
                ps.reputation.append(ReputationProposal(r.ident, "ip", cls, prov))

        elif r.kind == KIND_CVE:
            fam = None
            for c in r.cwe:
                if c in cwe_map:
                    fam = cwe_map[c]["family"]
                    break
            if fam:
                ps.coverage.append(CoverageNote(
                    r.ident, r.source,
                    f"relaciona-se a {r.cwe[0]}, já coberto pela família {fam}; "
                    f"revisar se o payload do CVE acrescenta uma variante nova."))
            else:
                cwes = ", ".join(r.cwe) or "sem CWE"
                ps.coverage.append(CoverageNote(
                    r.ident, r.source,
                    f"{cwes}: sem família correspondente no catálogo; candidato a análise humana."))

        elif r.kind == KIND_TECHNIQUE:
            if r.ident in known_tech:
                ps.coverage.append(CoverageNote(
                    r.ident, r.source, f"técnica {r.ident} já mapeada em pelo menos uma família do catálogo."))
            else:
                ps.coverage.append(CoverageNote(
                    r.ident, r.source,
                    f"técnica {r.ident} ('{r.title}') ainda NÃO mapeada; candidata a nova cobertura."))
        else:
            ps.skipped += 1

    return ps


_YAML_SINGLE_QUOTE = str.maketrans({"'": "''"})


def _q(s: str) -> str:
    return "'" + s.translate(_YAML_SINGLE_QUOTE) + "'"


def render_signature_yaml(proposals: list[SignatureProposal], family: str = "KW-SIG-INTEL",
                          generated_at: str | None = None) -> str:
    """Renderiza as propostas de assinatura como YAML no formato do catálogo, com status: proposed."""
    generated_at = generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [
        f"# KestrelWard — PROPOSTA de assinaturas vinda de threat-intel ({generated_at}).",
        "# NÃO aprovada: o Core recusa carregar 'status: proposed'. Um humano revisa, valida o anti-ReDoS/falso-positivo",
        "# e, se aceitar, muda 'status' para 'approved' (ou remove o campo) e integra ao catálogo com ids definitivos.",
        "catalog_version: 1",
        "status: proposed",
        f"family: {family}",
        "category: 'Threat Intel (proposta)'",
        "owasp: 'A06:2021'",
        "cwe: CWE-506",
        "mitre: T1505.003",
        "severity: 4",
        "target: url",
        "rules:",
    ]
    for i, p in enumerate(proposals, start=1):
        prov = p.provenance
        ref = (prov.get("refs") or ["(sem ref)"])[0]
        lines.append(f"  # origem: {prov.get('source')} {prov.get('ident')} — {ref}")
        lines.append(f"  - {{ id: {family}-{i:04d}, phrase: {_q(p.phrase)}, pl: 1 }}")
    return "\n".join(lines) + "\n"
