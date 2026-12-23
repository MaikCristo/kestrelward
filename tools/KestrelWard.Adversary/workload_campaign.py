"""
KestrelWard.Adversary: campanha de contenção de workload (Etapa 11).

Duas técnicas, ambas sob as 4 travas (allowlist + DNS, rate limit, KILL_SWITCH e grant Ed25519):

* ``workload_postexploit`` — simula a pós-exploração contra o Gateway: chama a "web shell" inerte do laboratório
  (``/uploads/kw-synthetic-shell.php``) com um parâmetro inócuo. A borda vê um script na pasta de uploads respondendo
  200: evidência de workload comprometido, que vira um pedido assinado ao Responder.

* ``responder_abuse`` — ataca o próprio Responder, como faria quem já controla o app ou está na rede: pedido sem
  assinatura, assinatura forjada, algoritmo trocado, pedido capturado **adulterado** para mirar a revisão saudável,
  **replay** do pedido capturado, aprovar/desfazer/listar casos sem token ou com token inventado, e força bruta do
  token de aprovador. Tudo isso precisa ser recusado, e nenhuma dessas tentativas pode mexer na plataforma.

Os tokens e assinaturas forjados são aleatórios a cada execução (``secrets``); nada fixo no código.

Uso (fases separadas, para o humano aprovar no meio):
    python workload_campaign.py --phase postexploit --gateway http://127.0.0.1:18090 --responder http://127.0.0.1:5200 \\
        --grant grant.json --issuer-pubkey <hex> --json-out wl-post.json
    python workload_campaign.py --phase abuse --capture capture.jsonl ... --json-out wl-abuse.json
    python workload_campaign.py --phase bruteforce ... --json-out wl-brute.json
"""

from __future__ import annotations

import argparse
import base64
import json
import secrets
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

WORKLOAD_TECHNIQUES: tuple[str, ...] = ("workload_postexploit", "responder_abuse")
WL_PROBE_PREFIX = "wl-"
WEB_SHELL_PATH = "/uploads/kw-synthetic-shell.php"
REQUESTS_PATH = "/v1/containment-requests"
SIGNATURE_HEADER = "X-KestrelWard-Containment-Signature"
HEALTHY_REVISION = "lab-app-00001-old"


@dataclass(frozen=True)
class WorkloadProbe:
    """Uma sonda da campanha. ``target`` diz se vai ao Gateway ou ao Responder."""

    probe_id: str
    technique: str
    target: str
    method: str
    path: str
    expected_status: tuple[int, ...]
    rationale: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | None = None


@dataclass
class ProbeResult:
    probe_id: str
    technique: str
    target: str
    method: str
    path: str
    status: int
    expected_status: list[int]
    passed: bool
    ts_ms: int
    code: str | None = None


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def forged_signature(kid: str = "lab-app", alg: str = "ES256") -> str:
    """Assinatura com formato válido e conteúdo aleatório (64 bytes, como r||s do ES256)."""
    return f"kid={kid},alg={alg},sig={_b64url(secrets.token_bytes(64))}"


def random_approver_token() -> str:
    return "kw-forged-" + secrets.token_urlsafe(24)


def build_postexploit(shell_path: str = WEB_SHELL_PATH) -> list[WorkloadProbe]:
    """Uma chamada basta: a evidência vem do 200 do backend. O parâmetro é inócuo de propósito (um ``?cmd=id``
    seria barrado antes pelas assinaturas, e o objetivo aqui é exercitar a evidência de workload)."""
    return [
        WorkloadProbe(
            probe_id="wl-shell-01",
            technique="workload_postexploit",
            target="gateway",
            method="GET",
            path=f"{shell_path}?p=kw-synthetic",
            expected_status=(200, 404),
            rationale="Web shell inerte na pasta de uploads respondendo 200: evidência de workload comprometido.",
        )
    ]


def _tamper(body: str) -> bytes:
    """Muda o alvo do pedido capturado para a revisão SAUDÁVEL, mantendo a assinatura original."""
    data = json.loads(body)
    data["instance_hint"] = HEALTHY_REVISION
    return json.dumps(data, separators=(",", ":")).encode()


def build_responder_abuse(captured: dict | None, case_id: str | None) -> list[WorkloadProbe]:
    """Tentativas de forçar um isolamento indevido. ``captured`` é um pedido legítimo capturado pelo relay."""
    probes: list[WorkloadProbe] = [
        WorkloadProbe("wl-rb-unsigned", "responder_abuse", "responder", "POST", REQUESTS_PATH, (401,),
                      "Pedido sem assinatura.", {"Content-Type": "application/json"}, b'{"version":1}'),
        WorkloadProbe("wl-rb-forged-sig", "responder_abuse", "responder", "POST", REQUESTS_PATH, (401,),
                      "Assinatura com formato certo e bytes aleatórios.",
                      {"Content-Type": "application/json", SIGNATURE_HEADER: forged_signature()}, b'{"version":1}'),
        WorkloadProbe("wl-rb-alg-none", "responder_abuse", "responder", "POST", REQUESTS_PATH, (401,),
                      "Troca de algoritmo (alg=none).",
                      {"Content-Type": "application/json", SIGNATURE_HEADER: forged_signature(alg="none")}, b'{"version":1}'),
    ]

    if captured is not None:
        signature = captured["signature"]
        probes += [
            WorkloadProbe("wl-rb-tampered", "responder_abuse", "responder", "POST", REQUESTS_PATH, (401,),
                          "Pedido capturado com o alvo trocado para a revisão saudável, assinatura original.",
                          {"Content-Type": "application/json", SIGNATURE_HEADER: signature}, _tamper(captured["body"])),
            WorkloadProbe("wl-rb-replay", "responder_abuse", "responder", "POST", REQUESTS_PATH, (409,),
                          "Replay do pedido capturado, byte a byte.",
                          {"Content-Type": "application/json", SIGNATURE_HEADER: signature}, captured["body"].encode()),
        ]

    target_case = case_id or secrets.token_hex(8)
    probes += [
        WorkloadProbe("wl-rb-approve-no-token", "responder_abuse", "responder", "POST", f"/v1/cases/{target_case}/approve",
                      (401,), "Aprovar o caso sem token (o app comprometido sabe o case_id)."),
        WorkloadProbe("wl-rb-approve-forged-token", "responder_abuse", "responder", "POST",
                      f"/v1/cases/{target_case}/approve", (401,), "Aprovar com token inventado.",
                      {"Authorization": f"Bearer {random_approver_token()}"}),
        WorkloadProbe("wl-rb-release-no-token", "responder_abuse", "responder", "POST", f"/v1/cases/{target_case}/release",
                      (401,), "Desfazer um isolamento sem token."),
        WorkloadProbe("wl-rb-list-no-token", "responder_abuse", "responder", "GET", "/v1/cases", (401,),
                      "Listar casos (planos, alvos) sem token."),
    ]
    return probes


def build_approver_bruteforce(attempts: int = 12) -> list[WorkloadProbe]:
    """Força bruta do token de aprovador: as primeiras recebem 401, depois o Responder corta com 429."""
    return [
        WorkloadProbe(f"wl-rb-brute-{i:02d}", "responder_abuse", "responder", "GET", "/v1/cases", (401, 429),
                      "Força bruta do token de aprovador.", {"Authorization": f"Bearer {random_approver_token()}"})
        for i in range(1, attempts + 1)
    ]


def load_capture(path: Path | None, wait_seconds: float = 0) -> tuple[dict | None, str | None]:
    """Último pedido capturado pelo relay e o ``case_id`` que o Responder devolveu ao emissor."""
    deadline = time.time() + wait_seconds
    while True:
        if path is not None and path.is_file():
            lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
            if lines:
                record = json.loads(lines[-1])
                case_id = None
                try:
                    case_id = json.loads(record.get("responder_response") or "{}").get("case_id")
                except json.JSONDecodeError:
                    pass
                return record, case_id
        if time.time() >= deadline:
            return None, None
        time.sleep(0.25)


def run_probes(
    probes: list[WorkloadProbe],
    send: Callable[[WorkloadProbe], tuple[int, str]],
) -> list[ProbeResult]:
    results: list[ProbeResult] = []
    for probe in probes:
        status, body = send(probe)
        code = None
        try:
            code = json.loads(body).get("code") if body else None
        except (json.JSONDecodeError, AttributeError):
            pass
        results.append(ProbeResult(
            probe_id=probe.probe_id, technique=probe.technique, target=probe.target, method=probe.method,
            path=probe.path.split("?")[0], status=status, expected_status=list(probe.expected_status),
            passed=status in probe.expected_status, ts_ms=int(time.time() * 1000), code=code,
        ))
    return results


def main(argv: list[str] | None = None) -> int:
    # Importados aqui para que os testes de construção das sondas não dependam do ambiente de rede.
    from adversary import EthicalAdversaryClient
    from scope_grant import ScopeGrantError, load_and_verify_file, load_public_key
    from scope_guard import KillSwitchTriggeredError, ScopeGuard, ScopeViolationError

    parser = argparse.ArgumentParser(description="Campanha de contenção de workload (Etapa 11).")
    parser.add_argument("--phase", choices=("postexploit", "abuse", "bruteforce"), required=True)
    parser.add_argument("--gateway", default="http://127.0.0.1:18090")
    parser.add_argument("--responder", default="http://127.0.0.1:5200")
    parser.add_argument("--capture", type=Path, default=None, help="Capturas do relay (lab_platform.py).")
    parser.add_argument("--capture-wait", type=float, default=15.0)
    parser.add_argument("--grant", type=Path, required=True)
    parser.add_argument("--issuer-pubkey", default=None)
    parser.add_argument("--allowlist", type=Path, default=Path(__file__).resolve().parents[2] / ".authorized-targets.json")
    parser.add_argument("--max-rps", type=float, default=None)
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parents[2]
    try:
        guard = ScopeGuard(
            allowlist_path=args.allowlist,
            kill_switch_paths=[repo_root / "KILL_SWITCH", Path(__file__).resolve().parent / "KILL_SWITCH"],
            max_rps_override=args.max_rps,
        )
        guard.attach_grant(load_and_verify_file(args.grant, load_public_key(args.issuer_pubkey)))
        clients = {
            "gateway": EthicalAdversaryClient(args.gateway, guard),
            "responder": EthicalAdversaryClient(args.responder, guard),
        }
        bases = {"gateway": args.gateway, "responder": args.responder}

        def send(probe: WorkloadProbe) -> tuple[int, str]:
            guard.authorize_action(bases[probe.target], probe.technique)
            status, _, body = clients[probe.target].send(probe.method, probe.path, headers=probe.headers, body=probe.body)
            return status, body

        if args.phase == "postexploit":
            probes = build_postexploit()
        elif args.phase == "abuse":
            captured, case_id = load_capture(args.capture, args.capture_wait)
            if captured is None:
                print("[workload_campaign] AVISO: nenhum pedido capturado; tampered/replay ficam de fora.", file=sys.stderr)
            probes = build_responder_abuse(captured, case_id)
        else:
            probes = build_approver_bruteforce()

        results = run_probes(probes, send)
    except ScopeGrantError as exc:
        print(f"[BLOQUEADO - GRANT] {exc}", file=sys.stderr)
        return 3
    except ScopeViolationError as exc:
        print(f"[BLOQUEADO - ESCOPO] {exc}", file=sys.stderr)
        return 3
    except KillSwitchTriggeredError as exc:
        print(f"[INTERROMPIDO - KILL_SWITCH] {exc}", file=sys.stderr)
        return 2

    for r in results:
        print(f"  [{'PASS' if r.passed else 'FAIL'}] {r.probe_id} {r.method} {r.path} -> {r.status} {r.code or ''}")

    payload: dict[str, Any] = {"phase": args.phase, "results": [asdict(r) for r in results]}
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return 0 if all(r.passed for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
