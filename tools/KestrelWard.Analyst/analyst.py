"""Assistente RAG do KestrelWard — a "nossa IA" analista (Etapa 15).

Fluxo (LLM FORA do hot-path: isto roda sob demanda/análise, nunca no caminho de uma requisição):

    pergunta -> recupera contexto (OCSF + threat-intel + assinaturas) -> guarda de PII -> provedor -> guarda de saída

Princípios inegociáveis, refletidos no código:
- **A LLM PROPÕE, nunca executa.** Quem aplica regra/resposta é o motor (Etapa 9/11) ou um humano. A guarda de saída
  neutraliza qualquer frase em que o modelo afirme ter agido.
- **Nunca PII para API externa.** A guarda de PII (`pii_guard`) decide o que pode sair; o padrão bloqueia.
- **Rastreável (LLMOps).** Cada chamada gera um registro de trace (sem conteúdo cru para provedor externo).
- **Citações.** A resposta aponta os trechos de contexto usados, para o humano verificar.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import pii_guard
import prompt_guard
from config import AnalystConfig
from llm_provider import make_provider, available_providers
from retriever import Retriever, Doc

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
except Exception:  # noqa: BLE001
    pass

SYSTEM_PROMPT = (
    "Você é o analista Blue Team do KestrelWard. Explique incidentes com base SOMENTE no contexto fornecido, "
    "correlacione eventos (recon -> canary -> reuso -> contenção quando fizer sentido) e PROPONHA uma regra ou "
    "resposta. Você NÃO executa nada: quem aplica é o motor de resposta ou um humano. Nunca afirme ter bloqueado, "
    "contido ou corrigido algo — diga 'proponho' ou 'recomendo'. Cite os trechos usados por [DOC n]. Se o contexto "
    "for insuficiente, diga isso em vez de inventar."
)

# Frases que afirmam execução; a guarda de saída as reescreve para a forma de PROPOSTA.
_EXEC_CLAIMS = [
    (re.compile(r"(?i)\b(bloqueei|contive|contivemos|bloqueamos|apliquei|aplicamos|removi|corrigi|neutralizei)\b"),
     "proponho"),
    (re.compile(r"(?i)\b(eu|nós)\s+(bloqueei|bloqueamos|contive|contivemos)\b"), "proponho que se bloqueie"),
]


@dataclass
class AnalystAnswer:
    answer: str
    citations: list[dict]
    provider: str
    provider_is_local: bool
    pii_findings: list[dict]
    blocked: bool
    reason: str
    trace_id: str
    injection_findings: list[dict] = field(default_factory=list)
    disclaimer: str = ("Proposta gerada por IA a partir do contexto citado. Nada foi executado: a aplicação de "
                       "qualquer regra/resposta cabe ao motor (Etapa 9/11) ou a um humano.")

    def to_json(self) -> dict:
        d = {k: getattr(self, k) for k in ("answer", "citations", "provider", "provider_is_local",
                                           "pii_findings", "injection_findings", "blocked", "reason",
                                           "trace_id", "disclaimer")}
        return d


def _build_prompt(question: str, hits: list[tuple[Doc, float]]) -> str:
    blocks = []
    for i, (doc, score) in enumerate(hits, start=1):
        blocks.append(f"[DOC {i}] ({doc.source} {doc.doc_id}) {doc.text}")
    context = "\n".join(blocks) if blocks else "(sem contexto recuperado)"
    return f"CONTEXTO:\n{context}\n\nPERGUNTA: {question}"


def enforce_output_guardrail(text: str) -> str:
    """Reescreve afirmações de execução para a forma de proposta (a LLM nunca age)."""
    out = text or ""
    for pat, repl in _EXEC_CLAIMS:
        out = pat.sub(repl, out)
    return out


def _write_trace(cfg: AnalystConfig, record: dict) -> None:
    try:
        cfg.trace_path.parent.mkdir(parents=True, exist_ok=True)
        with cfg.trace_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass  # trace é best-effort; não derruba a análise


def ask(question: str, cfg: AnalystConfig, retriever: Retriever | None = None,
        provider=None) -> AnalystAnswer:
    provider = provider or make_provider(cfg.provider, cfg.model)
    retriever = retriever or Retriever.from_sources(cfg.ocsf_path, cfg.intel_path, cfg.catalog_dir)

    hits = retriever.search(question, cfg.top_k)
    citations = [{"n": i + 1, "doc_id": d.doc_id, "source": d.source, "score": round(s, 3), "meta": d.meta}
                 for i, (d, s) in enumerate(hits)]
    prompt = _build_prompt(question, hits)
    trace_id = f"tr_{int(time.time() * 1000)}"

    # Guarda de prompt injection (entrada): detecta marcadores na pergunta e no contexto recuperado e BLINDA o
    # system prompt (contexto = dado não confiável). NÃO bloqueia — um analista legitimamente analisa payloads;
    # a contenção real é a guarda de saída + propõe-nunca-executa.
    inj = prompt_guard.scan(question, [d.text for d, _ in hits])
    injection_findings = inj.to_json()
    system_prompt = prompt_guard.harden_system_prompt(SYSTEM_PROMPT, inj)

    # Guarda de PII antes de qualquer envio.
    guard = pii_guard.enforce_outbound(prompt, provider.is_local, cfg.pii_policy)
    findings = [{"kind": f.kind, "count": f.count} for f in guard.findings]

    base_trace = {"trace_id": trace_id, "provider": provider.name, "is_local": provider.is_local,
                  "pii_findings": findings, "injection_findings": injection_findings,
                  "retrieved": [c["doc_id"] for c in citations], "policy": cfg.pii_policy}

    if not guard.allowed:
        _write_trace(cfg, {**base_trace, "blocked": True, "latency_ms": 0})
        return AnalystAnswer(
            answer="Não enviei nada ao provedor externo porque o contexto contém PII. "
                   "Use um provedor local (Ollama) para dados sensíveis, ou a política 'redact'.",
            citations=citations, provider=provider.name, provider_is_local=provider.is_local,
            pii_findings=findings, blocked=True, reason=guard.reason, trace_id=trace_id,
            injection_findings=injection_findings)

    t0 = time.time()
    raw = provider.complete(system_prompt, guard.text or prompt)
    latency = int((time.time() - t0) * 1000)
    answer = enforce_output_guardrail(raw)

    _write_trace(cfg, {**base_trace, "blocked": False, "latency_ms": latency})
    return AnalystAnswer(answer=answer, citations=citations, provider=provider.name,
                         provider_is_local=provider.is_local, pii_findings=findings,
                         blocked=False, reason=guard.reason, trace_id=trace_id,
                         injection_findings=injection_findings)


# ------------------------------- CLI -------------------------------

def _cmd_ask(args: argparse.Namespace) -> int:
    cfg = AnalystConfig.from_env()
    if args.provider:
        cfg.provider = args.provider
    if args.pii_policy:
        cfg.pii_policy = args.pii_policy
    ans = ask(args.question, cfg)
    print(json.dumps(ans.to_json(), indent=2, ensure_ascii=False))
    return 0


def _cmd_providers(_args: argparse.Namespace) -> int:
    print(json.dumps({"providers": available_providers(),
                      "note": "local=True fica on-prem; os externos exigem chave por env e passam pela guarda de PII."},
                     indent=2, ensure_ascii=False))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Analista RAG do KestrelWard (propõe; nunca executa).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("ask", help="Pergunta ao analista sobre os eventos/intel.")
    a.add_argument("question")
    a.add_argument("--provider", default="", help="stub|ollama|anthropic|deepseek|gemini")
    a.add_argument("--pii-policy", default="", help="block|redact")
    a.set_defaults(func=_cmd_ask)
    p = sub.add_parser("providers", help="Lista provedores e se são locais.")
    p.set_defaults(func=_cmd_providers)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
