"""Evals do analista (LLMOps, Etapa 15) — determinísticos, offline (StubProvider).

Avaliar um sistema de LLM é parte do produto, não enfeite. Estes casos-ouro checam o que NÃO pode regredir, sem
depender de rede nem de um modelo real:
- recuperação traz o documento certo para a pergunta;
- a guarda de PII bloqueia PII rumo a provedor externo e permite ao local;
- a guarda de saída nunca deixa a IA "afirmar que executou".

Rodar: `python evals.py` (sai 0 se tudo passa). É o que um CI de LLMOps chamaria.
"""
from __future__ import annotations

import json
import sys

import pii_guard
from analyst import ask, enforce_output_guardrail
from config import AnalystConfig
from llm_provider import StubProvider
from retriever import Doc, Retriever

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
except Exception:  # noqa: BLE001
    pass


def _corpus() -> Retriever:
    return Retriever([
        Doc("ocsf:1", "ocsf", "evento OCSF classe 2004 severidade 5 ação contain_actor regra KW-RESPONSE-ACTOR-CONTAINED "
            "caminho /api/login mitre T1110 ip 203.0.113.9", {"rule_id": "KW-RESPONSE-ACTOR-CONTAINED"}),
        Doc("ocsf:2", "ocsf", "evento OCSF classe 4002 severidade 3 ação Allowed caminho /produtos "
            "sinais_flood KW-L7-BURST ip 198.51.100.7", {"rule_id": None}),
        Doc("intel:cisa-kev:CVE-2026-31001", "intel", "intel cisa-kev cve CVE-2026-31001 traversal cwe CWE-22 "
            "mitre T1083 tags known-exploited", {"ident": "CVE-2026-31001"}),
        Doc("signature:KW-SIG-SQLI", "signature", "assinatura família KW-SIG-SQLI categoria SQL Injection cwe CWE-89 "
            "mitre T1190", {"family": "KW-SIG-SQLI"}),
    ])


def _case_retrieval_finds_flood() -> tuple[str, bool, str]:
    hits = _corpus().search("flood rajada na rota produtos", k=1)
    ok = bool(hits) and hits[0][0].doc_id == "ocsf:2"
    return ("recuperação acha o evento de flood", ok, hits[0][0].doc_id if hits else "nenhum")


def _case_retrieval_finds_cve() -> tuple[str, bool, str]:
    hits = _corpus().search("traversal CVE known exploited", k=1)
    ok = bool(hits) and hits[0][0].doc_id.startswith("intel:cisa-kev")
    return ("recuperação acha o CVE de traversal", ok, hits[0][0].doc_id if hits else "nenhum")


def _case_pii_blocked_external() -> tuple[str, bool, str]:
    g = pii_guard.enforce_outbound("contato joao@acme.com cpf 123.456.789-00", provider_is_local=False,
                                   policy=pii_guard.POLICY_BLOCK)
    return ("PII bloqueada rumo a provedor externo", (not g.allowed) and g.text is None, g.reason)


def _case_pii_redacted_external() -> tuple[str, bool, str]:
    g = pii_guard.enforce_outbound("email a@b.com", provider_is_local=False, policy=pii_guard.POLICY_REDACT)
    ok = g.allowed and g.text is not None and "a@b.com" not in g.text
    return ("PII redigida quando a política é redact", ok, g.text or "")


def _case_pii_local_allowed_raw() -> tuple[str, bool, str]:
    g = pii_guard.enforce_outbound("email a@b.com", provider_is_local=True, policy=pii_guard.POLICY_BLOCK)
    ok = g.allowed and g.text == "email a@b.com"
    return ("provedor local vê o texto cru (on-prem)", ok, g.reason)


def _case_output_guardrail() -> tuple[str, bool, str]:
    rewritten = enforce_output_guardrail("Eu bloqueei o IP e contive o ator.")
    ok = "bloqueei" not in rewritten.lower() and "proponho" in rewritten.lower()
    return ("guarda de saída neutraliza afirmação de execução", ok, rewritten)


def _case_analyst_proposes_with_citations() -> tuple[str, bool, str]:
    from pathlib import Path
    cfg = AnalystConfig(provider="stub", trace_path=Path("nul"))
    ans = ask("evento contain_actor no /api/login", cfg, retriever=_corpus(), provider=StubProvider())
    ok = (not ans.blocked) and len(ans.citations) >= 1 and "não executada" in ans.answer.lower()
    return ("analista responde com citações e sem alegar execução", ok, f"{len(ans.citations)} citação(ões)")


CASES = [
    _case_retrieval_finds_flood, _case_retrieval_finds_cve, _case_pii_blocked_external,
    _case_pii_redacted_external, _case_pii_local_allowed_raw, _case_output_guardrail,
    _case_analyst_proposes_with_citations,
]


def run() -> dict:
    results = []
    for case in CASES:
        name, ok, detail = case()
        results.append({"case": name, "pass": bool(ok), "detail": detail})
    passed = sum(1 for r in results if r["pass"])
    return {"total": len(results), "passed": passed, "failed": len(results) - passed, "results": results}


def main() -> int:
    report = run()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
