"""Modelo interno normalizado de threat-intel (Etapa 13).

Um `IntelRecord` é a forma comum para onde TODO feed converge, venha ele do CISA KEV, NVD, MITRE ATT&CK, abuse.ch ou
GreyNoise. O resto do pipeline (armazenar, propor regra) só conhece este modelo, nunca o formato cru de cada fonte.

Somente dados PÚBLICOS de advisory trafegam aqui. Nunca escreva neste modelo credencial, PII, token real de usuário
ou segredo — vale a mesma regra do resto do projeto.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

# Tipos de indicador que sabemos representar.
KIND_CVE = "cve"            # vulnerabilidade (KEV, NVD)
KIND_TECHNIQUE = "technique"  # técnica MITRE ATT&CK
KIND_IP = "ip"              # IP de abuso (abuse.ch, GreyNoise)
KIND_URL = "url"            # URL de abuso (abuse.ch URLhaus)
KNOWN_KINDS = frozenset({KIND_CVE, KIND_TECHNIQUE, KIND_IP, KIND_URL})

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_CWE_RE = re.compile(r"^CWE-\d+$")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class IntelRecord:
    """Um indicador de ameaça normalizado, agnóstico de fonte.

    `source`  — nome do feed (ex.: 'cisa-kev').
    `kind`    — um de KNOWN_KINDS.
    `ident`   — identificador estável dentro da fonte (ex.: 'CVE-2024-1234', 'T1190', '203.0.113.9').
    `title`   — rótulo humano curto.
    `cwe`/`mitre` — listas de 'CWE-NNN' / 'TNNNN' associadas (podem ser vazias).
    `refs`    — URLs de referência (advisory oficial).
    `published` — data ISO da fonte, se houver.
    `severity` — 1..5 no nosso padrão (None se a fonte não disser).
    `tags`    — rótulos livres da fonte (ex.: 'known-exploited', 'malware:cobalt-strike').
    `extra`   — campos crus úteis, sem segredos.
    """

    source: str
    kind: str
    ident: str
    title: str = ""
    cwe: tuple[str, ...] = ()
    mitre: tuple[str, ...] = ()
    refs: tuple[str, ...] = ()
    published: str | None = None
    severity: int | None = None
    tags: tuple[str, ...] = ()
    extra: dict = field(default_factory=dict)
    ingested_at: str = field(default_factory=_now_iso)

    def key(self) -> str:
        """Chave de deduplicação estável (fonte + tipo + identificador)."""
        return f"{self.source}:{self.kind}:{self.ident}".lower()

    def content_hash(self) -> str:
        """Hash do conteúdo material (ignora `ingested_at`), para detectar mudança real."""
        material = "|".join([
            self.source, self.kind, self.ident, self.title,
            ",".join(self.cwe), ",".join(self.mitre), ",".join(self.refs),
            self.published or "", str(self.severity or ""), ",".join(self.tags),
        ])
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def to_json(self) -> dict:
        d = asdict(self)
        for k in ("cwe", "mitre", "refs", "tags"):
            d[k] = list(getattr(self, k))
        return d

    def validate(self) -> list[str]:
        errors: list[str] = []
        if self.kind not in KNOWN_KINDS:
            errors.append(f"kind desconhecido: {self.kind!r}")
        if not self.ident:
            errors.append("ident vazio")
        if self.kind == KIND_CVE and not _CVE_RE.match(self.ident):
            errors.append(f"ident de CVE inválido: {self.ident!r}")
        if self.kind == KIND_TECHNIQUE and not _TECH_RE.match(self.ident):
            errors.append(f"técnica MITRE inválida: {self.ident!r}")
        for c in self.cwe:
            if not _CWE_RE.match(c):
                errors.append(f"CWE inválido: {c!r}")
        for t in self.mitre:
            if not _TECH_RE.match(t):
                errors.append(f"técnica MITRE inválida em mitre[]: {t!r}")
        if self.severity is not None and not (1 <= self.severity <= 5):
            errors.append(f"severity fora de 1..5: {self.severity}")
        return errors


def record_from_json(d: dict) -> IntelRecord:
    return IntelRecord(
        source=d["source"], kind=d["kind"], ident=d["ident"], title=d.get("title", ""),
        cwe=tuple(d.get("cwe", [])), mitre=tuple(d.get("mitre", [])), refs=tuple(d.get("refs", [])),
        published=d.get("published"), severity=d.get("severity"), tags=tuple(d.get("tags", [])),
        extra=d.get("extra", {}), ingested_at=d.get("ingested_at", _now_iso()),
    )
