"""
KestrelWard.Adversary: relatório de prova do abuso de autenticação/API (Etapa 10).

Cruza três fontes:
  1. o transcript do agente (`--agent-json`): quais sondas `ab-*` foram enviadas, em ordem;
  2. o OCSF do DEFENSOR (`--ocsf`): o que o KestrelWard detectou e decidiu em cada sonda;
  3. o log de acessos do backend de laboratório (`--hits-log`, de `lab_backend.py`): o que de fato chegou ao backend.

E responde, por técnica (`auth_bruteforce`, `jwt_forgery`, `api_enumeration`):
  - em qual sonda o abuso foi detectado (sinal `KW-AUTH-*` / `KW-API-*` no OCSF);
  - em qual sonda a primeira tentativa foi barrada antes do backend;
  - se alguma sonda posterior ao primeiro bloqueio ainda chegou ao backend (vazamento = falha);
  - quantos palpites de senha chegaram ao backend.

Também verifica a higiene da telemetria: nenhuma conta, senha ou token sintético pode aparecer em claro no OCSF.

Uso:
    python auth_proof.py --ocsf logs/kestrelward-ocsf.jsonl --agent-json run.json --hits-log lab-hits.jsonl \\
        --engagement-id eng-etapa10 --require-enforce --out docs/provas/etapa10.md
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from auth_campaign import AUTH_PROBE_PREFIX, AUTH_TECHNIQUES
from signature_proof import _iter_events, _probe_id_of

# Sinais que contam como "detecção" de cada técnica.
EXPECTED_SIGNALS: dict[str, tuple[str, ...]] = {
    "auth_bruteforce": ("KW-AUTH-BRUTEFORCE", "KW-AUTH-STUFFING"),
    "jwt_forgery": (
        "KW-AUTH-JWT-NONE",
        "KW-AUTH-JWT-KID-INJECTION",
        "KW-AUTH-JWT-KEY-INJECTION",
        "KW-AUTH-JWT-ALG-CONFUSION",
        "KW-AUTH-TOKEN-FORGERY",
    ),
    "api_enumeration": ("KW-API-ENUM",),
}

# Valores sintéticos que NUNCA podem aparecer no OCSF (conta, senha, assinatura do token).
PRIVACY_CANARIES: tuple[str, ...] = (
    "kw-synthetic-target@",
    "kw-synthetic-user",
    "kw-synthetic-guess",
    "kw-synthetic-leaked",
    "kw-synthetic-invalid-signature",
)


@dataclass
class ProbeOutcome:
    probe_id: str
    signals: list[str] = field(default_factory=list)
    action: str | None = None
    response_action: str | None = None
    reached_backend: bool = False
    backend_status: int | None = None
    attacker_status: int | None = None


@dataclass
class TechniqueReport:
    technique: str
    probes: list[ProbeOutcome] = field(default_factory=list)

    @property
    def detected_at(self) -> int | None:
        wanted = EXPECTED_SIGNALS[self.technique]
        for i, p in enumerate(self.probes, 1):
            if any(s in wanted for s in p.signals):
                return i
        return None

    @property
    def first_block_at(self) -> int | None:
        for i, p in enumerate(self.probes, 1):
            if p.action == "Blocked":
                return i
        return None

    @property
    def contained(self) -> bool:
        return any(p.response_action in ("contain_actor", "contained") for p in self.probes)

    @property
    def leaks(self) -> list[str]:
        first = self.first_block_at
        if first is None:
            return []
        return [p.probe_id for p in self.probes[first:] if p.reached_backend]

    @property
    def reached_backend(self) -> int:
        return sum(1 for p in self.probes if p.reached_backend)

    @property
    def signals(self) -> list[str]:
        seen: list[str] = []
        for p in self.probes:
            for s in p.signals:
                if s not in seen:
                    seen.append(s)
        return seen

    def passed(self, require_enforce: bool) -> bool:
        if self.detected_at is None:
            return False
        if require_enforce:
            return self.first_block_at is not None and not self.leaks
        return True


@dataclass
class AuthProofReport:
    techniques: list[TechniqueReport]
    privacy_leaks: list[str]
    unverified_events: int
    require_enforce: bool

    @property
    def passed(self) -> bool:
        return (
            bool(self.techniques)
            and all(t.passed(self.require_enforce) for t in self.techniques)
            and not self.privacy_leaks
        )


def analyze(
    agent: dict[str, Any],
    ocsf_lines: Iterable[str],
    hits_lines: Iterable[str],
    engagement_id: str | None = None,
    require_enforce: bool = False,
) -> AuthProofReport:
    """Monta o relatório a partir do transcript, do OCSF do defensor e do log do backend de laboratório."""
    ocsf_lines = list(ocsf_lines)
    by_technique: dict[str, TechniqueReport] = {}
    outcomes: dict[str, ProbeOutcome] = {}
    for step in agent.get("steps", []):
        technique, probe_id = step.get("technique"), step.get("probe_id")
        if technique not in AUTH_TECHNIQUES or not probe_id or not probe_id.startswith(AUTH_PROBE_PREFIX):
            continue
        report = by_technique.setdefault(technique, TechniqueReport(technique))
        outcome = ProbeOutcome(probe_id=probe_id, attacker_status=step.get("http_status"))
        report.probes.append(outcome)
        outcomes[probe_id] = outcome

    unverified = 0
    for evt in _iter_events(ocsf_lines):
        if evt.get("class_uid") != 4002:
            continue
        pid = _probe_id_of(evt)
        if pid not in outcomes:
            continue
        if engagement_id is not None:
            eng = evt.get("engagement") or {}
            if eng.get("engagement_id") != engagement_id:
                continue
            if not eng.get("verified", False):
                unverified += 1
        outcome = outcomes[pid]
        outcome.signals = list((evt.get("auth_abuse") or {}).get("signals") or [])
        outcome.action = evt.get("action")
        outcome.response_action = (evt.get("response") or {}).get("action")

    for line in hits_lines:
        line = line.strip()
        if not line:
            continue
        try:
            hit = json.loads(line)
        except json.JSONDecodeError:
            continue
        pid = hit.get("probe_id")
        if pid in outcomes:
            outcomes[pid].reached_backend = True
            outcomes[pid].backend_status = hit.get("status")

    raw = "\n".join(ocsf_lines)
    privacy = [c for c in PRIVACY_CANARIES if c in raw]

    ordered = [by_technique[t] for t in AUTH_TECHNIQUES if t in by_technique]
    return AuthProofReport(ordered, privacy, unverified, require_enforce)


def to_markdown(r: AuthProofReport, engagement_id: str | None) -> str:
    def ok(flag: bool) -> str:
        return "✅" if flag else "❌"

    lines = [
        "# Prova da Etapa 10: abuso de autenticação e de API",
        "",
        f"- Engajamento: `{engagement_id or '(não filtrado)'}`",
        f"- Exigência: {'bloqueio em Enforce' if r.require_enforce else 'detecção (Monitor aceito)'}",
        f"- Resultado: **{'PASSOU' if r.passed else 'FALHOU'}**",
        f"- Higiene da telemetria (nenhuma conta/senha/token sintético em claro no OCSF): {ok(not r.privacy_leaks)}"
        + (f" — vazou: {', '.join(r.privacy_leaks)}" if r.privacy_leaks else ""),
        "",
        "| Técnica | Sondas | Detectado na | 1º bloqueio na | Contido | Chegaram ao backend | Vazamentos após bloqueio | OK |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for t in r.techniques:
        lines.append(
            f"| `{t.technique}` | {len(t.probes)} | {t.detected_at or '—'} | {t.first_block_at or '—'} | "
            f"{'sim' if t.contained else 'não'} | {t.reached_backend} | {len(t.leaks)} | {ok(t.passed(r.require_enforce))} |"
        )
    lines.append("")
    for t in r.techniques:
        lines.append(f"## `{t.technique}`")
        lines.append("")
        lines.append(f"Sinais observados: {', '.join(f'`{s}`' for s in t.signals) or 'nenhum'}")
        lines.append("")
        lines.append("| # | Sonda | Atacante viu | Defensor | Sinais | Backend |")
        lines.append("|---|---|---|---|---|---|")
        for i, p in enumerate(t.probes, 1):
            backend = f"{p.backend_status}" if p.reached_backend else "não chegou"
            lines.append(
                f"| {i} | `{p.probe_id}` | {p.attacker_status} | {p.action or '—'}"
                f"{' / ' + p.response_action if p.response_action else ''} | {', '.join(p.signals) or '—'} | {backend} |"
            )
        lines.append("")
    if r.unverified_events:
        lines.append(f"> ⚠️ {r.unverified_events} evento(s) do engajamento sem rótulo verificado (HMAC).")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description="Prova da Etapa 10 (abuso de autenticação/API).")
    parser.add_argument("--ocsf", type=Path, required=True)
    parser.add_argument("--agent-json", type=Path, required=True)
    parser.add_argument("--hits-log", type=Path, required=True)
    parser.add_argument("--engagement-id", default=None)
    parser.add_argument("--require-enforce", action="store_true")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    agent = json.loads(args.agent_json.read_text(encoding="utf-8"))
    report = analyze(
        agent,
        args.ocsf.read_text(encoding="utf-8").splitlines(),
        args.hits_log.read_text(encoding="utf-8").splitlines() if args.hits_log.exists() else [],
        engagement_id=args.engagement_id or agent.get("engagement_id"),
        require_enforce=args.require_enforce,
    )
    md = to_markdown(report, args.engagement_id or agent.get("engagement_id"))
    print(md)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
