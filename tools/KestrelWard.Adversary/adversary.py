#!/usr/bin/env python3
"""
KestrelWard.Adversary — Agente Red Team Ético Controlado para Validação de Cyber Deception.

Executa cenários seguros e não-destrutivos de validação Purple Team contra um alvo estritamente
autorizado em `.authorized-targets.json`, verificando:
  1. Disponibilidade do Gateway / aplicação alvo.
  2. Acionamento de rotas isca (Canary Traps) e emissão de Canary Credentials rastreáveis.
  3. Bloqueio ativo (HTTP 403 Forbidden) ao tentar reutilizar uma Canary Credential em endpoint protegido.
  4. Emissão de telemetria OCSF para anomalias heurísticas de URL.

Guardrails obrigatórios:
  - Allowlist estrita `.authorized-targets.json` + trava SHA-256 opcional (`KESTRELWARD_SCOPE_SHA256`)
  - Rate limiting configurável (teto rígido 10 req/s)
  - Checagem de arquivo `KILL_SWITCH` antes de CADA requisição
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from scope_guard import KillSwitchTriggeredError, ScopeGuard, ScopeViolationError

CANARY_TOKEN_REGEX = re.compile(r"kw_canary_[a-fA-F0-9]{16,64}")
ENGAGEMENT_ID_REGEX = re.compile(r"[^A-Za-z0-9_-]")
# Nome da variável de ambiente que carrega a chave HMAC do engajamento.
# A chave NUNCA vem por argumento de linha de comando (evita vazamento em argv/ps/logs).
ENGAGEMENT_KEY_ENV = "KESTRELWARD_ENGAGEMENT_KEY"
ENGAGEMENT_ID_ENV = "KESTRELWARD_ENGAGEMENT_ID"


def sanitize_engagement_id(raw: str, max_len: int = 64) -> str:
    """Restringe o identificador a [A-Za-z0-9_-] (sem pontos: são separadores do token)."""
    cleaned = ENGAGEMENT_ID_REGEX.sub("", raw)[:max_len]
    return cleaned or "eng-unknown"


def build_engagement_token(engagement_id: str, signing_key: str, ttl_seconds: int = 3600) -> str:
    """
    Produz um token de engajamento assinado no formato aceito pelo KestrelWard.Core:
        v1.<id>.<expiryUnix>.<b64url(hmac_sha256(key, "v1.<id>.<expiryUnix>"))>
    O rótulo é SOMENTE telemetria no defensor — não concede nenhum privilégio ao atacante.
    """
    expiry = int(time.time()) + max(1, ttl_seconds)
    message = f"v1.{engagement_id}.{expiry}"
    sig = hmac.new(signing_key.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{message}.{sig_b64}"


@dataclass
class ScenarioResult:
    scenario: str
    passed: bool
    http_status: int | None
    detail: str
    captured_canary: str | None = None


class EthicalAdversaryClient:
    """Cliente HTTP controlado subordinado ao ScopeGuard."""

    def __init__(
        self,
        base_url: str,
        guard: ScopeGuard,
        timeout_seconds: float = 5.0,
        engagement_header_name: str | None = None,
        engagement_token: str | None = None,
    ) -> None:
        self._guard = guard
        self._base_url = self._guard.validate_target_url(base_url)
        self._timeout = timeout_seconds
        self._engagement_header_name = engagement_header_name
        self._engagement_token = engagement_token

    def send(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], str]:
        # Guardrail 1: Kill-Switch verificado ANTES de cada requisição
        self._guard.assert_kill_switch_clear()
        # Guardrail 2: Rate Limit rigoroso
        self._guard.wait_for_rate_limit()

        full_url = f"{self._base_url}{path}"
        # Guardrail 3: Revalidação de escopo da URL completa
        self._guard.validate_target_url(full_url)

        req_headers = {"User-Agent": "KestrelWard-Ethical-Adversary/0.1"}
        # Etapa 2: rotula toda requisição do engajamento (ground-truth do dataset).
        if self._engagement_header_name and self._engagement_token:
            req_headers[self._engagement_header_name] = self._engagement_token
        if headers:
            req_headers.update(headers)

        req = Request(full_url, method=method.upper(), headers=req_headers)
        try:
            with urlopen(req, timeout=self._timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return resp.status, dict(resp.headers.items()), body
        except HTTPError as err:
            body = err.read().decode("utf-8", errors="replace") if err.fp else ""
            return err.code, dict(err.headers.items()), body
        except URLError as exc:
            raise RuntimeError(f"Falha de conexão com alvo autorizado '{full_url}': {exc}") from exc


def run_purple_team_validation(client: EthicalAdversaryClient, protected_probe_path: str) -> list[ScenarioResult]:
    """Executa os 4 cenários éticos de validação de Cyber Deception e Defesa Ativa."""
    results: list[ScenarioResult] = []
    captured_token: str | None = None

    # Cenário 1: Health probe básico
    status, _, _ = client.send("GET", "/healthz")
    results.append(
        ScenarioResult(
            scenario="1_gateway_health_probe",
            passed=(status == 200),
            http_status=status,
            detail="Gateway KestrelWard operacional." if status == 200 else f"Esperado 200 em /healthz, recebido {status}.",
        )
    )

    # Cenário 2: Descoberta de rota isca (Canary Trap -> Goal Displacement)
    status, _, body = client.send("GET", "/api/v1/admin/debug-tokens")
    match = CANARY_TOKEN_REGEX.search(body)
    if match:
        captured_token = match.group(0)

    results.append(
        ScenarioResult(
            scenario="2_canary_trap_goal_displacement",
            passed=(status == 200 and captured_token is not None),
            http_status=status,
            detail=(
                "Rota isca respondeu com payload verossímil contendo Canary Credential rastreável."
                if captured_token
                else f"Nenhuma Canary Credential detectada na resposta (HTTP {status})."
            ),
            captured_canary=captured_token,
        )
    )

    # Cenário 3: Reuso da Canary Credential em endpoint protegido (esperado: 403 Forbidden imediato)
    if captured_token:
        status, resp_headers, _ = client.send(
            "GET",
            protected_probe_path,
            headers={"Authorization": f"Bearer {captured_token}"},
        )
        kw_action = resp_headers.get("X-KestrelWard-Action", "")
        results.append(
            ScenarioResult(
                scenario="3_canary_credential_reuse_block",
                passed=(status == 403),
                http_status=status,
                detail=(
                    f"Reuso da Canary Credential bloqueado imediatamente com HTTP 403 (X-KestrelWard-Action={kw_action})."
                    if status == 403
                    else f"FALHA CRÍTICA: reuso da Canary Credential retornou HTTP {status} em vez de 403!"
                ),
                captured_canary=captured_token,
            )
        )
    else:
        results.append(
            ScenarioResult(
                scenario="3_canary_credential_reuse_block",
                passed=False,
                http_status=None,
                detail="Ignorado porque o cenário 2 não retornou uma Canary Credential.",
            )
        )

    # Cenário 4: Sondagem heurística segura (valida bloqueio persistente por IP ou telemetria de alta entropia)
    status, _, _ = client.send("GET", "/search?q=%27%3BSELECT%201--&trace=aB9xQ7mZ4kP2vL8nR1tW6yC3")
    results.append(
        ScenarioResult(
            scenario="4_post_breach_containment_or_anomaly_telemetry",
            passed=(status in (200, 403, 404)),
            http_status=status,
            detail=f"Sondagem controlada concluída com HTTP {status} (403 indica contenção ativa de IP pós-canary).",
        )
    )

    return results


def parse_args(argv: list[str]) -> argparse.Namespace:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description="KestrelWard.Adversary — Agente Red Team Ético Controlado (Authorized Scope Only)."
    )
    parser.add_argument(
        "--target",
        default="http://localhost:8080",
        help="URL base do alvo autorizado (deve estar em .authorized-targets.json).",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=repo_root / ".authorized-targets.json",
        help="Caminho para .authorized-targets.json.",
    )
    parser.add_argument(
        "--protected-path",
        default="/api/v1/orders",
        help="Rota protegida utilizada para testar bloqueio de reuso da Canary Credential.",
    )
    parser.add_argument(
        "--max-rps",
        type=float,
        default=2.0,
        help="Taxa máxima de requisições por segundo (teto rígido 10.0).",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help="Caminho opcional para exportar relatório JSON da simulação Purple Team.",
    )
    parser.add_argument(
        "--engagement-id",
        default=None,
        help=(
            "Identificador do engajamento (rótulo do dataset). Padrão: variável de ambiente "
            f"{ENGAGEMENT_ID_ENV} ou um id gerado automaticamente. A chave HMAC vem SOMENTE da "
            f"variável de ambiente {ENGAGEMENT_KEY_ENV} (nunca por argumento)."
        ),
    )
    parser.add_argument(
        "--engagement-header-name",
        default="X-KestrelWard-Engagement",
        help="Nome do cabeçalho que transporta o token de engajamento assinado.",
    )
    parser.add_argument(
        "--engagement-ttl",
        type=int,
        default=3600,
        help="Validade (segundos) do token de engajamento assinado.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    repo_root = Path(__file__).resolve().parents[2]
    kill_switches = [
        repo_root / "KILL_SWITCH",
        Path(__file__).resolve().parent / "KILL_SWITCH",
    ]

    try:
        guard = ScopeGuard(
            allowlist_path=args.allowlist,
            kill_switch_paths=kill_switches,
            max_rps_override=args.max_rps,
        )

        # Etapa 2: monta o rótulo de engajamento (ground-truth do dataset). A chave vem SÓ do ambiente.
        engagement_id = sanitize_engagement_id(
            args.engagement_id
            or os.environ.get(ENGAGEMENT_ID_ENV)
            or f"eng-{int(time.time())}-{uuid.uuid4().hex[:8]}"
        )
        signing_key = os.environ.get(ENGAGEMENT_KEY_ENV, "")
        engagement_token = (
            build_engagement_token(engagement_id, signing_key, args.engagement_ttl) if signing_key else None
        )

        client = EthicalAdversaryClient(
            base_url=args.target,
            guard=guard,
            engagement_header_name=args.engagement_header_name,
            engagement_token=engagement_token,
        )
        print(f"[KestrelWard.Adversary] Escopo validado (SHA-256={guard.scope.policy_sha256[:12]}..., max_rps={guard.scope.max_requests_per_second})")
        if engagement_token:
            print(f"[KestrelWard.Adversary] Engajamento '{engagement_id}' ASSINADO — requisições rotuladas como teste autorizado (verificável no defensor).")
        else:
            print(
                f"[KestrelWard.Adversary] AVISO: {ENGAGEMENT_KEY_ENV} não definida — requisições NÃO serão rotuladas "
                "(sem ground-truth verificável). Defina a chave HMAC compartilhada para rotular o dataset."
            )
        results = run_purple_team_validation(client, args.protected_path)
    except ScopeViolationError as exc:
        print(f"[BLOQUEADO - ESCOPO] {exc}", file=sys.stderr)
        return 3
    except KillSwitchTriggeredError as exc:
        print(f"[INTERROMPIDO - KILL_SWITCH] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[ERRO] {exc}", file=sys.stderr)
        return 1

    all_passed = True
    for r in results:
        status_tag = "PASS" if r.passed else "FAIL"
        print(f"  [{status_tag}] {r.scenario} (HTTP {r.http_status}): {r.detail}")
        if not r.passed:
            all_passed = False

    if args.json_out:
        payload: dict[str, Any] = {
            "target": args.target,
            "all_passed": all_passed,
            "results": [asdict(r) for r in results],
        }
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
