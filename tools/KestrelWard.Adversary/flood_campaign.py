"""
KestrelWard.Adversary: campanha de flood na camada 7 (Etapa 12).

Gera um flood L7 **limitado e autorizado** contra um alvo de LABORATÓRIO, para provar que a defesa detecta rajada,
flood sustentado e martelo de rota cara, e contém o ator. **Não é uma ferramenta de DoS:** está preso às 4 travas do
Adversary (allowlist + DNS, rate limit, KILL_SWITCH, grant Ed25519) e a uma 5ª trava só do flood
(`ScopeGuard.authorize_flood`): tetos rígidos de RPS, duração e total de requisições, e alvo obrigatoriamente em
loopback ou rede privada. Para teste de carga de verdade em produção, use uma ferramenta de mercado (k6, JMeter,
Locust) no seu ambiente — este flood existe para exercitar a detecção, não para medir capacidade.

Perfis (`--profile`):
  * ``burst``        — alta taxa por poucos segundos (dispara ``KW-L7-BURST`` e, mantido, contém o ator);
  * ``sustained``    — taxa média por mais tempo (dispara ``KW-L7-SUSTAINED``);
  * ``route-hammer`` — martela uma rota cara (dispara ``KW-L7-ROUTE-HAMMER``).

O flood de muitos atores (``KW-L7-DISTRIBUTED``) e o surto global exigem IPs de origem distintos, o que não se simula
por loopback; esses estão cobertos pela suíte de testes do Core.

Uso:
  python flood_campaign.py --profile burst --target http://127.0.0.1:18090 --path /produtos \\
      --rps 120 --seconds 6 --grant grant.json --issuer-pubkey <hex> --json-out flood.json
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

FLOOD_TECHNIQUE = "l7_flood"
SILENT_BLOCK_STATUS = 404  # resposta silenciosa padrão do motor quando o ator é contido

PROFILES: dict[str, dict[str, Any]] = {
    "burst": {"rps": 120.0, "seconds": 6.0, "path": "/produtos",
              "expect": ["KW-L7-BURST"], "rationale": "Rajada curta e intensa do mesmo ator."},
    "sustained": {"rps": 30.0, "seconds": 12.0, "path": "/produtos",
                  "expect": ["KW-L7-SUSTAINED"], "rationale": "Taxa média mantida por mais tempo."},
    "route-hammer": {"rps": 20.0, "seconds": 8.0, "path": "/api/reports/vendas",
                     "expect": ["KW-L7-ROUTE-HAMMER"], "rationale": "Martelo numa rota cara (relatório)."},
}


@dataclass
class FloodResult:
    profile: str
    target: str
    path: str
    effective_rps: float
    effective_seconds: float
    planned_requests: int
    sent_requests: int
    elapsed_seconds: float
    status_counts: dict[str, int] = field(default_factory=dict)
    first_contained_ms: int | None = None  # ms desde o início até a primeira resposta de ator contido
    contained: bool = False
    aborted_kill_switch: bool = False
    expected_signals: list[str] = field(default_factory=list)


def _send(target: str, path: str, timeout: float) -> int:
    req = Request(f"{target}{path}", method="GET", headers={"User-Agent": "KestrelWard-Ethical-Adversary/flood"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status
    except HTTPError as err:
        return err.code
    except URLError:
        return 0


def run_flood(guard, target: str, profile: str, rps: float, seconds: float, path: str) -> FloodResult:
    """Dispara o flood dentro dos tetos. ``guard`` é um ScopeGuard com grant anexado."""
    # 5ª trava: valida grant + alvo loopback/privado, aplica tetos e reserva o orçamento.
    eff_rps, eff_seconds, planned = guard.authorize_flood(target, rps, seconds)
    # Trava 1 (allowlist + DNS) uma vez sobre a URL base.
    guard.validate_target_url(target)

    result = FloodResult(
        profile=profile, target=target, path=path, effective_rps=eff_rps, effective_seconds=eff_seconds,
        planned_requests=planned, sent_requests=0, elapsed_seconds=0.0,
        expected_signals=PROFILES[profile]["expect"],
    )
    status_counts: dict[int, int] = {}
    workers = min(guard.FLOOD_MAX_CONCURRENCY, max(1, int(eff_rps)))
    interval = 1.0 / eff_rps
    start = time.monotonic()

    def record(status: int, dispatch_monotonic: float) -> None:
        status_counts[status] = status_counts.get(status, 0) + 1
        if status == SILENT_BLOCK_STATUS and result.first_contained_ms is None:
            result.first_contained_ms = int((dispatch_monotonic - start) * 1000)
            result.contained = True

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = []
        for i in range(planned):
            # KILL_SWITCH verificado a cada requisição disparada (trava 3).
            try:
                guard.assert_kill_switch_clear()
            except Exception:
                result.aborted_kill_switch = True
                break

            target_time = start + i * interval
            now = time.monotonic()
            if target_time > now:
                time.sleep(target_time - now)
            if time.monotonic() - start > eff_seconds + 5.0:
                break

            dispatch = time.monotonic()
            futures.append(pool.submit(lambda d=dispatch: (_send(target, path, 5.0), d)))
            result.sent_requests += 1

        for fut in futures:
            status, dispatch = fut.result()
            record(status, dispatch)

    result.elapsed_seconds = round(time.monotonic() - start, 3)
    result.status_counts = {str(k): v for k, v in sorted(status_counts.items())}
    return result


def main(argv: list[str] | None = None) -> int:
    from scope_grant import ScopeGrantError, load_and_verify_file, load_public_key
    from scope_guard import KillSwitchTriggeredError, ScopeGuard, ScopeViolationError

    parser = argparse.ArgumentParser(description="Campanha de flood L7 LIMITADO (Etapa 12).")
    parser.add_argument("--profile", choices=sorted(PROFILES), required=True)
    parser.add_argument("--target", default="http://127.0.0.1:18090")
    parser.add_argument("--path", default=None, help="Rota alvo (padrão: a do perfil).")
    parser.add_argument("--rps", type=float, default=None, help="Requisições/s (limitado pelo teto rígido).")
    parser.add_argument("--seconds", type=float, default=None, help="Duração (limitada pelo teto rígido).")
    parser.add_argument("--grant", type=Path, required=True)
    parser.add_argument("--issuer-pubkey", default=None)
    parser.add_argument("--allowlist", type=Path,
                        default=Path(__file__).resolve().parents[2] / ".authorized-targets.json")
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args(argv)

    defaults = PROFILES[args.profile]
    rps = args.rps if args.rps is not None else defaults["rps"]
    seconds = args.seconds if args.seconds is not None else defaults["seconds"]
    path = args.path if args.path is not None else defaults["path"]

    repo_root = Path(__file__).resolve().parents[2]
    try:
        guard = ScopeGuard(
            allowlist_path=args.allowlist,
            kill_switch_paths=[repo_root / "KILL_SWITCH", Path(__file__).resolve().parent / "KILL_SWITCH"],
        )
        guard.attach_grant(load_and_verify_file(args.grant, load_public_key(args.issuer_pubkey)))
        result = run_flood(guard, args.target, args.profile, rps, seconds, path)
    except ScopeGrantError as exc:
        print(f"[BLOQUEADO - GRANT] {exc}", file=sys.stderr)
        return 3
    except ScopeViolationError as exc:
        print(f"[BLOQUEADO - ESCOPO] {exc}", file=sys.stderr)
        return 3
    except KillSwitchTriggeredError as exc:
        print(f"[INTERROMPIDO - KILL_SWITCH] {exc}", file=sys.stderr)
        return 2

    print(f"  perfil={result.profile} rps={result.effective_rps} seg={result.effective_seconds} "
          f"planejadas={result.planned_requests} enviadas={result.sent_requests}")
    print(f"  status={result.status_counts} contido={result.contained} "
          f"t_contencao={result.first_contained_ms} ms")

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(asdict(result), indent=2, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
