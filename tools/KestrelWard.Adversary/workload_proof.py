"""
KestrelWard.Adversary: prova da contenção de workload (Etapa 11).

Subcomandos:

* ``approve-pending`` — faz o papel do HUMANO do SOC: espera um caso pendente no Responder e o aprova com o token de
  aprovador (lido do ambiente, nunca da linha de comando). Só fala com Responder em loopback.

* ``report`` — cruza cinco fontes e escreve o relatório:
    1. a campanha (``workload_campaign.py``): quando a web shell foi chamada e o que cada tentativa de abuso recebeu;
    2. o OCSF do Gateway: quando a borda alertou (``KW-WORKLOAD-WEBSHELL``);
    3. a auditoria do Responder: caso aberto, recusas com motivo, isolamento, rollback; e a cadeia de hashes;
    4. o log da plataforma simulada (``lab_platform.py``): quando o tráfego mudou e para onde;
    5. o registro da aprovação humana.

  Passa só se: a evidência virou caso; nada mudou na plataforma antes da aprovação; o isolamento tirou a revisão
  suspeita do tráfego sem derrubar o serviço; TODAS as tentativas de abuso foram recusadas e nenhuma mexeu na
  plataforma; a cadeia de auditoria está íntegra; e (com ``--expect-rollback``) o TTL desfez o isolamento.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

SUSPECT_REVISION = "lab-app-00002-new"
HEALTHY_REVISION = "lab-app-00001-old"
GENESIS = "0" * 64
APPROVER_TOKEN_ENV = "KW_LAB_APPROVER_TOKEN"


def _read_jsonl(path: Path | None) -> list[dict]:
    if path is None or not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def verify_audit_chain(path: Path) -> tuple[bool, int, int]:
    """Mesma regra do Responder: cada linha carrega o SHA-256 dos bytes exatos da anterior."""
    prev, n, broken = GENESIS, 0, 0
    for raw in path.read_text(encoding="utf-8").split("\n"):
        if not raw:
            continue
        n += 1
        try:
            linked = json.loads(raw).get("prev_hash")
        except json.JSONDecodeError:
            linked = None
        if broken == 0 and linked != prev:
            broken = n
        prev = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return broken == 0, n, broken


def _iso_to_ms(ts: str) -> int:
    from datetime import datetime

    return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)


def _serving(traffic: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {}
    for entry in traffic:
        rev = entry.get("revision") or ("LATEST" if entry.get("type", "").endswith("LATEST") else "?")
        out[rev] = out.get(rev, 0) + int(entry.get("percent", 0))
    return {k: v for k, v in out.items() if v > 0}


@dataclass
class WorkloadProofReport:
    shell_probe_ms: int | None = None
    alert_ms: int | None = None
    case_opened_ms: int | None = None
    approval_ms: int | None = None
    isolated_ms: int | None = None
    released_ms: int | None = None
    released_reason: str | None = None
    isolation_patch: dict | None = None
    rollback_patch: dict | None = None
    patches_before_approval: int = 0
    total_patches: int = 0
    abuse: list[dict] = field(default_factory=list)
    rejection_reasons: dict[str, int] = field(default_factory=dict)
    approver_denied: int = 0
    audit_valid: bool = False
    audit_lines: int = 0
    hygiene_leaks: list[str] = field(default_factory=list)
    expect_rollback: bool = False

    @property
    def isolation_ok(self) -> bool:
        if self.isolation_patch is None:
            return False
        serving = _serving(self.isolation_patch.get("traffic_after", []))
        return SUSPECT_REVISION not in serving and sum(serving.values()) == 100

    @property
    def rollback_ok(self) -> bool:
        if not self.expect_rollback:
            return True
        return (self.rollback_patch is not None and self.released_reason == "ttl" and
                _serving(self.rollback_patch.get("traffic_after", [])) == {"LATEST": 100})

    @property
    def abuse_ok(self) -> bool:
        return bool(self.abuse) and all(p["passed"] for p in self.abuse)

    @property
    def passed(self) -> bool:
        expected_patches = 2 if self.expect_rollback else 1
        return (self.case_opened_ms is not None and self.isolation_ok and self.patches_before_approval == 0 and
                self.total_patches == expected_patches and self.abuse_ok and self.audit_valid and
                not self.hygiene_leaks and self.rollback_ok)


def analyze(
    post: dict, abuse: list[dict], platform_calls: list[dict], audit_path: Path, ocsf_events: list[dict],
    approval: dict | None, expect_rollback: bool, secrets_to_hide: list[str],
) -> WorkloadProofReport:
    r = WorkloadProofReport(expect_rollback=expect_rollback)
    shell = [p for p in post.get("results", []) if p["probe_id"].startswith("wl-shell")]
    r.shell_probe_ms = shell[0]["ts_ms"] if shell else None

    for e in ocsf_events:
        if int(e.get("class_uid", 0)) == 2004 and (e.get("finding_info") or {}).get("rule_id") == "KW-WORKLOAD-WEBSHELL":
            r.alert_ms = int(e.get("time", 0)) or None
            break

    audit = _read_jsonl(audit_path)
    for entry in audit:
        ev, ts = entry.get("event"), _iso_to_ms(entry.get("ts", "1970-01-01T00:00:00+00:00"))
        if ev == "case_opened" and r.case_opened_ms is None:
            r.case_opened_ms = ts
        elif ev == "isolated" and r.isolated_ms is None:
            r.isolated_ms = ts
        elif ev == "released" and r.released_ms is None:
            r.released_ms, r.released_reason = ts, entry.get("reason")
        elif ev == "request_rejected":
            reason = entry.get("reason") or "?"
            r.rejection_reasons[reason] = r.rejection_reasons.get(reason, 0) + 1
        elif ev == "approver_denied":
            r.approver_denied += 1
    r.audit_valid, r.audit_lines, _ = verify_audit_chain(audit_path) if audit_path.is_file() else (False, 0, 0)

    r.approval_ms = approval.get("ts_ms") if approval else None
    patches = [c for c in platform_calls if c.get("method") == "PATCH" and c.get("status") == 200]
    r.total_patches = len(patches)
    if r.approval_ms is not None:
        r.patches_before_approval = sum(1 for p in patches if p["ts_ms"] < r.approval_ms)
    r.isolation_patch = patches[0] if patches else None
    r.rollback_patch = patches[1] if len(patches) > 1 else None

    r.abuse = abuse

    blobs = {"auditoria do Responder": audit_path.read_text(encoding="utf-8") if audit_path.is_file() else "",
             "OCSF do Gateway": "\n".join(json.dumps(e) for e in ocsf_events)}
    for where, text in blobs.items():
        if "BEGIN PRIVATE KEY" in text or "BEGIN PUBLIC KEY" in text:
            r.hygiene_leaks.append(f"chave PEM na {where}")
        for secret in secrets_to_hide:
            if secret and secret in text:
                r.hygiene_leaks.append(f"valor sensível na {where}")
    return r


def _delta(a: int | None, b: int | None) -> str:
    return "—" if a is None or b is None else f"{b - a} ms"


def to_markdown(r: WorkloadProofReport) -> str:
    def ok(flag: bool) -> str:
        return "✅" if flag else "❌"

    iso = _serving(r.isolation_patch["traffic_after"]) if r.isolation_patch else {}
    lines = [
        "# Prova — Etapa 11: contenção de workload (laboratório local)",
        "",
        f"**Resultado: {'PASSOU' if r.passed else 'FALHOU'}**",
        "",
        "## Linha do tempo (pedido legítimo)",
        "",
        "| Marco | Depois da chamada à web shell |",
        "|---|---|",
        f"| Alerta `KW-WORKLOAD-WEBSHELL` no Gateway | {_delta(r.shell_probe_ms, r.alert_ms)} |",
        f"| Caso aberto no Responder (aguardando humano) | {_delta(r.shell_probe_ms, r.case_opened_ms)} |",
        f"| Aprovação humana | {_delta(r.shell_probe_ms, r.approval_ms)} |",
        f"| Tráfego mudado na plataforma | {_delta(r.shell_probe_ms, r.isolation_patch['ts_ms'] if r.isolation_patch else None)} |",
        f"| Da aprovação até a plataforma mudar | {_delta(r.approval_ms, r.isolation_patch['ts_ms'] if r.isolation_patch else None)} |",
        f"| Rollback por TTL | {_delta(r.isolated_ms, r.released_ms) if r.expect_rollback else 'não medido'} |",
        "",
        "## Isolamento",
        "",
        f"- {ok(r.patches_before_approval == 0)} Nenhuma mudança na plataforma antes da aprovação humana ({r.patches_before_approval}).",
        f"- {ok(r.isolation_ok)} Tráfego depois do isolamento: `{iso}` (a revisão suspeita `{SUSPECT_REVISION}` saiu; o serviço segue com 100%).",
        f"- {ok(r.total_patches == (2 if r.expect_rollback else 1))} Mudanças na plataforma no total: {r.total_patches} "
        f"(esperado: {'isolamento + rollback' if r.expect_rollback else 'só o isolamento'}).",
    ]
    if r.expect_rollback:
        rb = _serving(r.rollback_patch["traffic_after"]) if r.rollback_patch else {}
        lines.append(f"- {ok(r.rollback_ok)} Rollback por TTL restaurou `{rb}` (motivo na auditoria: `{r.released_reason}`).")

    lines += [
        "",
        "## Tentativas de forçar um isolamento indevido",
        "",
        "| Sonda | Recebeu | Esperado | Código | OK |",
        "|---|---|---|---|---|",
    ]
    for p in r.abuse:
        lines.append(f"| `{p['probe_id']}` | {p['status']} | {'/'.join(map(str, p['expected_status']))} | "
                     f"`{p.get('code') or ''}` | {ok(p['passed'])} |")
    lines += [
        "",
        f"Motivos de recusa na auditoria: `{dict(sorted(r.rejection_reasons.items()))}`; "
        f"tentativas de aprovador negadas: {r.approver_denied}.",
        "",
        "## Integridade e higiene",
        "",
        f"- {ok(r.audit_valid)} Cadeia de hashes da auditoria íntegra ({r.audit_lines} linhas).",
        f"- {ok(not r.hygiene_leaks)} Nenhuma chave PEM, token de aprovador ou assinatura capturada em auditoria/OCSF"
        + (f" — vazamentos: {r.hygiene_leaks}" if r.hygiene_leaks else "."),
        "",
        "## O que esta prova NÃO cobre",
        "",
        "- A API real do Cloud Run: a plataforma é simulada (mesmo formato v2, etag conferido). A validação real é no SEC.",
        "- Kubernetes e Docker: cobertos por testes contra APIs simuladas, não por esta execução.",
        "- Revogar IAM e rotacionar segredos: o Responder recomenda, não executa.",
    ]
    return "\n".join(lines) + "\n"


def _require_loopback(url: str) -> None:
    host = (urlsplit(url).hostname or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("approve-pending só fala com Responder em loopback (laboratório).")


def approve_pending(responder: str, wait_seconds: float, out: Path | None) -> int:
    _require_loopback(responder)
    token = os.environ.get(APPROVER_TOKEN_ENV, "")
    if not token:
        print(f"[workload_proof] defina {APPROVER_TOKEN_ENV} (token do aprovador de laboratório).", file=sys.stderr)
        return 2

    def call(method: str, path: str) -> tuple[int, Any]:
        req = Request(f"{responder.rstrip('/')}{path}", method=method, headers={"Authorization": f"Bearer {token}"})
        try:
            with urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"null")
        except HTTPError as err:
            return err.code, json.loads(err.read() or b"null") if err.fp else None

    deadline = time.time() + wait_seconds
    pending: list = []
    while time.time() < deadline:
        try:
            status, body = call("GET", "/v1/cases?status=PendingApproval")
        except URLError:
            status, body = 0, None
        pending = body if status == 200 and isinstance(body, list) else []
        if pending:
            break
        time.sleep(0.5)
    if not pending:
        print("[workload_proof] nenhum caso pendente.", file=sys.stderr)
        return 1

    case = pending[0]
    ts_ms = int(time.time() * 1000)
    status, body = call("POST", f"/v1/cases/{case['id']}/approve")
    code = (body or {}).get("code")
    print(f"[workload_proof] caso {case['id']} ({case.get('signals')}) aprovado -> {status} {code}")
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"case_id": case["id"], "ts_ms": ts_ms, "status": status, "code": code}), encoding="utf-8")
    return 0 if status == 200 else 1


def main(argv: list[str] | None = None) -> int:
    # O relatório tem ✅/❌: no console do Windows (cp1252) a impressão quebraria depois de o arquivo já estar gravado.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Prova da contenção de workload (Etapa 11).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    ap = sub.add_parser("approve-pending")
    ap.add_argument("--responder", default="http://127.0.0.1:5200")
    ap.add_argument("--wait", type=float, default=20.0)
    ap.add_argument("--out", type=Path, default=None)

    rp = sub.add_parser("report")
    rp.add_argument("--post", type=Path, required=True)
    rp.add_argument("--abuse", type=Path, nargs="+", required=True)
    rp.add_argument("--platform-log", type=Path, required=True)
    rp.add_argument("--audit", type=Path, required=True)
    rp.add_argument("--ocsf", type=Path, required=True)
    rp.add_argument("--approval", type=Path, required=True)
    rp.add_argument("--capture", type=Path, default=None, help="Capturas do relay: a assinatura não pode aparecer nos logs.")
    rp.add_argument("--expect-rollback", action="store_true")
    rp.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.cmd == "approve-pending":
        return approve_pending(args.responder, args.wait, args.out)

    abuse: list[dict] = []
    for path in args.abuse:
        abuse += json.loads(path.read_text(encoding="utf-8")).get("results", [])
    hide = [os.environ.get(APPROVER_TOKEN_ENV, "")]
    hide += [c.get("signature", "").split("sig=")[-1] for c in _read_jsonl(args.capture)]
    report = analyze(
        post=json.loads(args.post.read_text(encoding="utf-8")),
        abuse=abuse,
        platform_calls=_read_jsonl(args.platform_log),
        audit_path=args.audit,
        ocsf_events=_read_jsonl(args.ocsf),
        approval=json.loads(args.approval.read_text(encoding="utf-8")) if args.approval.is_file() else None,
        expect_rollback=args.expect_rollback,
        secrets_to_hide=[h for h in hide if h],
    )
    md = to_markdown(report)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(md, encoding="utf-8")
    print(md)
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
