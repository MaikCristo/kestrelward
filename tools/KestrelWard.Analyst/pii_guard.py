"""Guarda de PII para o assistente (Etapa 15) — "nunca PII para API externa".

Regra do projeto: dados sensíveis (CPF, e-mail, JWT, chaves/segredos, tokens) **não saem** para uma API de LLM
externa. Um modelo LOCAL (Ollama) roda on-prem e pode ver o texto cru; um modelo EXTERNO (pago) não.

Políticas configuráveis (padrão: BLOCK):
- `block`  → se há PII e o provedor é externo, RECUSA a chamada (oriente usar o modelo local).
- `redact` → anonimiza a PII (mesmo espírito do `scrub_text` do dataset_extractor) e envia o texto já limpo.

Reaproveita os padrões de PII do pipeline de dados (e-mail, CPF, JWT) e acrescenta chaves/segredos e bearer tokens.
Nunca registra o valor cru da PII — só o tipo e a contagem.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

POLICY_BLOCK = "block"
POLICY_REDACT = "redact"
POLICIES = frozenset({POLICY_BLOCK, POLICY_REDACT})

# Padrões de PII/segredo. Os três primeiros são os mesmos do ml-pipeline/dataset_extractor (consistência).
_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("cpf", re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("api_key", re.compile(r"(?i)\b(?:api[_-]?key|secret|token|senha|password)\b\s*[:=]\s*[\"']?[A-Za-z0-9._\-]{8,}")),
]

_REDACTION = "[REDIGIDO]"


@dataclass(frozen=True)
class PiiFinding:
    kind: str
    count: int


def scan(text: str) -> list[PiiFinding]:
    """Lista os TIPOS de PII encontrados e a contagem — nunca o valor em si."""
    out: list[PiiFinding] = []
    for kind, pat in _PATTERNS:
        n = len(pat.findall(text or ""))
        if n:
            out.append(PiiFinding(kind, n))
    return out


def redact(text: str) -> str:
    cleaned = text or ""
    for _kind, pat in _PATTERNS:
        cleaned = pat.sub(_REDACTION, cleaned)
    return cleaned


@dataclass
class GuardResult:
    allowed: bool
    text: str | None          # texto a enviar (possivelmente redigido); None se bloqueado
    findings: list[PiiFinding]
    reason: str


def enforce_outbound(text: str, provider_is_local: bool, policy: str = POLICY_BLOCK) -> GuardResult:
    """Aplica a política antes de enviar `text` a um provedor. Modelo local vê o texto cru (fica on-prem)."""
    if policy not in POLICIES:
        raise ValueError(f"política de PII inválida: {policy!r} (use {sorted(POLICIES)})")
    findings = scan(text)

    if provider_is_local:
        # On-prem: pode ver o cru. Ainda assim reportamos os achados para auditoria.
        return GuardResult(True, text, findings, "provedor local (on-prem): texto cru permitido.")

    if not findings:
        return GuardResult(True, text, [], "sem PII detectada; envio ao provedor externo permitido.")

    if policy == POLICY_REDACT:
        return GuardResult(True, redact(text), findings,
                           f"PII redigida antes do envio externo ({sum(f.count for f in findings)} ocorrência(s)).")

    # POLICY_BLOCK
    kinds = ", ".join(sorted({f.kind for f in findings}))
    return GuardResult(False, None, findings,
                       f"PII detectada ({kinds}) e provedor é externo: chamada BLOQUEADA. "
                       "Use um provedor local (Ollama) para dados sensíveis, ou a política 'redact'.")
