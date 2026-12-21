"""
KestrelWard.McpServer — Autenticação e autorização por token de capacidade (Etapa 6).

O servidor MCP expõe telemetria de segurança (eventos OCSF, IPs, reuso de credenciais isca) e uma
ação com efeito colateral (abrir ticket no Jira). Sem controle de acesso, qualquer cliente MCP
conectado leria a telemetria e dispararia ações. Esta camada adiciona:

  - **Token de capacidade** validado por ferramenta, com **escopos** `read` e `write`.
  - **Secure-by-default (fail-closed):** se nenhum token está configurado e o modo inseguro não foi
    explicitamente habilitado, TODAS as ferramentas negam acesso.
  - **Comparação em tempo constante** (`hmac.compare_digest`) — sem oráculo de timing no token.
  - **Auditoria** de cada decisão no `stderr` (o `stdout` é reservado ao protocolo MCP via stdio),
    registrando apenas o **fingerprint** SHA-256 do token — NUNCA o token em claro.

Configuração (ambiente):
  - `KESTRELWARD_MCP_TOKEN`           → token de OPERADOR (escopos read + write)
  - `KESTRELWARD_MCP_READONLY_TOKEN`  → token SOMENTE-LEITURA (escopo read)
  - `KESTRELWARD_MCP_ALLOW_INSECURE=1`→ permite rodar SEM token (apenas uso local confiável)
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import sys
from dataclasses import dataclass

READ = "read"
WRITE = "write"

OPERATOR_TOKEN_ENV = "KESTRELWARD_MCP_TOKEN"
READONLY_TOKEN_ENV = "KESTRELWARD_MCP_READONLY_TOKEN"
INSECURE_ENV = "KESTRELWARD_MCP_ALLOW_INSECURE"


@dataclass(frozen=True)
class AuthResult:
    """Resultado de uma decisão de autorização."""

    granted: bool
    scope: str
    principal: str  # "operator" | "readonly" | "insecure" | "anonymous"
    reason: str
    token_fp: str


def fingerprint(token: str) -> str:
    """Fingerprint estável do token (SHA-256 truncado) para auditoria. Nunca revela o token."""
    if not token:
        return "-"
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]


class McpAuthenticator:
    """Autenticador por token de capacidade com escopos e modo fail-closed."""

    def __init__(self, operator_token: str = "", readonly_token: str = "", allow_insecure: bool = False) -> None:
        self._operator = operator_token or ""
        self._readonly = readonly_token or ""
        self._allow_insecure = allow_insecure

    @classmethod
    def from_env(cls) -> "McpAuthenticator":
        return cls(
            operator_token=os.environ.get(OPERATOR_TOKEN_ENV, "").strip(),
            readonly_token=os.environ.get(READONLY_TOKEN_ENV, "").strip(),
            allow_insecure=os.environ.get(INSECURE_ENV, "").strip().lower() in ("1", "true", "yes"),
        )

    @property
    def _configured(self) -> bool:
        return bool(self._operator or self._readonly)

    @property
    def mode(self) -> str:
        """`token` (há token configurado), `insecure` (sem token, permitido) ou `locked` (fail-closed)."""
        if self._configured:
            return "token"
        return "insecure" if self._allow_insecure else "locked"

    @staticmethod
    def _matches(candidate: str, expected: str) -> bool:
        if not candidate or not expected:
            return False
        # Comparação em tempo constante para não vazar o comprimento/prefixo correto por timing.
        return hmac.compare_digest(candidate, expected)

    def _resolve_principal(self, token: str) -> tuple[str, frozenset[str]]:
        if self._operator and self._matches(token, self._operator):
            return "operator", frozenset({READ, WRITE})
        if self._readonly and self._matches(token, self._readonly):
            return "readonly", frozenset({READ})
        return "anonymous", frozenset()

    def authorize(self, token: str, required_scope: str) -> AuthResult:
        """Autoriza (ou nega) o `token` para o `required_scope`. Fail-closed por padrão."""
        fp = fingerprint(token)

        if not self._configured:
            if self._allow_insecure:
                return AuthResult(True, required_scope, "insecure",
                                  "modo inseguro habilitado (nenhum token configurado)", fp)
            return AuthResult(
                False, required_scope, "anonymous",
                f"servidor MCP bloqueado (fail-closed): configure {OPERATOR_TOKEN_ENV} "
                f"ou {READONLY_TOKEN_ENV}, ou defina {INSECURE_ENV}=1 apenas para uso local confiável.",
                fp,
            )

        principal, scopes = self._resolve_principal(token)
        if required_scope in scopes:
            return AuthResult(True, required_scope, principal, "autorizado", fp)
        if principal == "anonymous":
            return AuthResult(False, required_scope, principal, "token ausente ou inválido.", fp)
        return AuthResult(False, required_scope, principal,
                          f"escopo '{required_scope}' negado para o principal '{principal}'.", fp)


def audit(result: AuthResult, tool: str) -> None:
    """Registra a decisão de autorização no stderr (stdout é reservado ao protocolo MCP via stdio)."""
    record = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "component": "kestrelward-mcp-auth",
        "tool": tool,
        "scope": result.scope,
        "granted": result.granted,
        "principal": result.principal,
        "token_fp": result.token_fp,  # fingerprint — NUNCA o token em claro
        "reason": result.reason,
    }
    print(json.dumps(record, ensure_ascii=False), file=sys.stderr, flush=True)


_AUTHENTICATOR: McpAuthenticator | None = None


def get_authenticator() -> McpAuthenticator:
    """Retorna o autenticador do processo (lazy, a partir do ambiente)."""
    global _AUTHENTICATOR
    if _AUTHENTICATOR is None:
        _AUTHENTICATOR = McpAuthenticator.from_env()
    return _AUTHENTICATOR


def set_authenticator(authenticator: McpAuthenticator) -> None:
    """Injeta um autenticador (usado em testes)."""
    global _AUTHENTICATOR
    _AUTHENTICATOR = authenticator


def enforce(auth_token: str, required_scope: str, tool: str) -> AuthResult:
    """Autoriza e audita em um passo. As ferramentas chamam isto antes de qualquer trabalho/efeito."""
    result = get_authenticator().authorize(auth_token, required_scope)
    audit(result, tool)
    return result
