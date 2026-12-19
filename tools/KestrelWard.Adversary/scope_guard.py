"""
KestrelWard.Adversary — Cryptographic Scope Guard, Rate Limiter & Kill-Switch.

Implementa as 3 travas obrigatórias de governança ética para execução controlada
em ambientes autorizados (DEV / SEC / Docker interno):
  1. Allowlist estrita validada contra `.authorized-targets.json` (hostname + IP resolvido + CIDRs)
     com suporte a trava criptográfica SHA-256 (`KESTRELWARD_SCOPE_SHA256`).
  2. Rate limiter com teto rígido (impede uso como ferramenta de negação de serviço).
  3. Verificação síncrona de arquivo `KILL_SWITCH` antes de cada requisição HTTP.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse


class ScopeViolationError(PermissionError):
    """Lançada quando o alvo não pertence explicitamente à allowlist autorizada."""


class KillSwitchTriggeredError(RuntimeError):
    """Lançada imediatamente quando o arquivo KILL_SWITCH é detectado no disco."""


@dataclass(frozen=True)
class AuthorizedScope:
    """Representa o escopo autorizado carregado de `.authorized-targets.json`."""

    allowed_hosts: frozenset[str]
    allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    allowed_schemes: frozenset[str]
    max_requests_per_second: float
    policy_sha256: str


class ScopeGuard:
    """Guarda de escopo ético com validação criptográfica, rate limit e kill-switch."""

    HARD_MAX_RPS = 10.0

    def __init__(
        self,
        allowlist_path: Path,
        kill_switch_paths: Iterable[Path],
        max_rps_override: float | None = None,
    ) -> None:
        self._allowlist_path = allowlist_path.resolve()
        self._kill_switch_paths = [p.resolve() for p in kill_switch_paths]
        self._scope = self._load_and_verify_scope(max_rps_override)
        self._last_request_monotonic: float = 0.0

    @property
    def scope(self) -> AuthorizedScope:
        return self._scope

    def _load_and_verify_scope(self, max_rps_override: float | None) -> AuthorizedScope:
        if not self._allowlist_path.is_file():
            raise ScopeViolationError(
                f"Arquivo obrigatório de allowlist não encontrado: {self._allowlist_path}. "
                "Execução bloqueada por segurança (Fail-Closed)."
            )

        raw_bytes = self._allowlist_path.read_bytes()
        actual_sha256 = hashlib.sha256(raw_bytes).hexdigest().lower()

        expected_sha256 = os.environ.get("KESTRELWARD_SCOPE_SHA256", "").strip().lower()
        if expected_sha256 and actual_sha256 != expected_sha256:
            raise ScopeViolationError(
                "Falha na verificação criptográfica SHA-256 de `.authorized-targets.json`. "
                f"Esperado={expected_sha256}, Atual={actual_sha256}."
            )

        data = json.loads(raw_bytes.decode("utf-8"))
        hosts = frozenset(h.strip().lower() for h in data.get("allowed_hosts", []) if h.strip())
        schemes = frozenset(s.strip().lower() for s in data.get("allowed_schemes", ["http", "https"]))
        cidrs = tuple(ipaddress.ip_network(c.strip(), strict=False) for c in data.get("allowed_cidrs", []))

        if not hosts and not cidrs:
            raise ScopeViolationError("Allowlist vazia em `.authorized-targets.json`. Execução recusada.")

        configured_rps = float(data.get("max_requests_per_second", 2.0))
        effective_rps = configured_rps if max_rps_override is None else min(configured_rps, max_rps_override)
        effective_rps = max(0.2, min(effective_rps, self.HARD_MAX_RPS))

        return AuthorizedScope(
            allowed_hosts=hosts,
            allowed_cidrs=cidrs,
            allowed_schemes=schemes,
            max_requests_per_second=effective_rps,
            policy_sha256=actual_sha256,
        )

    def assert_kill_switch_clear(self) -> None:
        """Aborta imediatamente se qualquer arquivo KILL_SWITCH existir."""
        for ks_path in self._kill_switch_paths:
            if ks_path.exists():
                raise KillSwitchTriggeredError(
                    f"KILL_SWITCH detectado em '{ks_path}'. Encerrando execução ofensiva controlada imediatamente."
                )

    def validate_target_url(self, target_url: str) -> str:
        """Valida estritamente esquema, hostname e TODOS os IPs resolvidos contra `.authorized-targets.json`."""
        parsed = urlparse(target_url)
        scheme = (parsed.scheme or "").lower()
        hostname = (parsed.hostname or "").strip().lower()

        if scheme not in self._scope.allowed_schemes:
            raise ScopeViolationError(f"Esquema '{scheme}' não autorizado. Permitidos: {sorted(self._scope.allowed_schemes)}")

        if not hostname:
            raise ScopeViolationError(f"URL inválida ou sem hostname: '{target_url}'")

        host_explicitly_allowed = hostname in self._scope.allowed_hosts

        # Verifica se hostname já é um endereço IP literal
        try:
            literal_ip = ipaddress.ip_address(hostname)
            if not (host_explicitly_allowed or self._ip_in_allowed_cidrs(literal_ip)):
                raise ScopeViolationError(
                    f"IP '{literal_ip}' recusado pela allowlist `.authorized-targets.json`."
                )
            return target_url.rstrip("/")
        except ValueError:
            pass

        if not host_explicitly_allowed:
            raise ScopeViolationError(
                f"Hostname externo '{hostname}' RECUSADO. Apenas alvos explicitamente listados em "
                f"`{self._allowlist_path.name}` são permitidos."
            )

        # Proteção contra DNS Rebinding: todos os IPs resolvidos também devem pertencer aos CIDRs internos permitidos
        try:
            addr_infos = socket.getaddrinfo(hostname, parsed.port or (443 if scheme == "https" else 80))
            resolved_ips = {ipaddress.ip_address(info[4][0]) for info in addr_infos}
        except socket.gaierror as exc:
            raise ScopeViolationError(f"Não foi possível resolver hostname autorizado '{hostname}': {exc}") from exc

        for ip_obj in resolved_ips:
            if not self._ip_in_allowed_cidrs(ip_obj):
                raise ScopeViolationError(
                    f"Hostname '{hostname}' resolveu para IP externo não autorizado '{ip_obj}'. "
                    "Execução bloqueada por proteção contra DNS rebinding."
                )

        return target_url.rstrip("/")

    def wait_for_rate_limit(self) -> None:
        """Aplica intervalo mínimo entre requisições respeitando o teto de RPS autorizado."""
        min_interval = 1.0 / self._scope.max_requests_per_second
        now = time.monotonic()
        elapsed = now - self._last_request_monotonic
        if self._last_request_monotonic > 0 and elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        self._last_request_monotonic = time.monotonic()

    def _ip_in_allowed_cidrs(self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        return any(ip_obj in cidr for cidr in self._scope.allowed_cidrs)
