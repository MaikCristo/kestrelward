"""Recuperador leve para o RAG (Etapa 15) — sem dependências pesadas, testável offline.

Monta um corpus de "documentos" a partir das fontes que o KestrelWard já produz — eventos OCSF, a base de threat-intel
(Etapa 13) e o catálogo de assinaturas — e recupera os trechos mais relevantes para uma pergunta usando pontuação por
termos no estilo **BM25** (só stdlib: `math` + `re`).

Por que não LangChain/embeddings agora: para a escala de um app/API e para manter tudo grátis, Apache-2.0 e
determinístico nos testes, um recuperador por termos basta e não cria lock-in. Há um gancho (`Retriever.from_sources`)
para, no futuro, plugar um backend vetorial sem mudar o resto.
"""
from __future__ import annotations

import json
import math
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _fold(text: str) -> str:
    """Normaliza acentos (ação -> acao) para o casamento de termos não depender de acentuação."""
    return "".join(c for c in unicodedata.normalize("NFKD", text or "") if not unicodedata.combining(c))


def _tok(text: str) -> list[str]:
    # Descarta tokens de 1 caractere (ruído/stopwords curtas) para evitar casamentos espúrios.
    return [t for t in _TOKEN_RE.findall(_fold(text).lower()) if len(t) > 1]


@dataclass
class Doc:
    doc_id: str
    source: str          # 'ocsf' | 'intel' | 'signature'
    text: str
    meta: dict


# ------------------------------- construtores de corpus -------------------------------

def docs_from_ocsf(path: Path, limit: int = 2000) -> list[Doc]:
    docs: list[Doc] = []
    if not path.is_file():
        return docs
    with path.open(encoding="utf-8") as fh:
        for i, line in enumerate(fh):
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            req = e.get("http_request") or {}
            fi = e.get("finding_info") or {}
            l7 = e.get("l7_flood") or {}
            ip = (e.get("src_endpoint") or {}).get("ip")
            parts = [
                f"evento OCSF classe {e.get('class_uid')}", f"severidade {e.get('severity_id')}",
                f"ação {e.get('action')}", f"caminho {req.get('url_path', '')}",
                f"regra {fi.get('rule_id', '')}", f"mitre {fi.get('mitre_attack', '')}",
                ("sinais_flood " + ",".join(l7.get("signals", []))) if l7.get("signals") else "",
                f"ip {ip}" if ip else "",
            ]
            docs.append(Doc(f"ocsf:{e.get('event_id', i)}", "ocsf", " ".join(p for p in parts if p),
                            {"time_iso": e.get("time_iso"), "action": e.get("action"),
                             "rule_id": fi.get("rule_id"), "ip": ip, "path": req.get("url_path")}))
            if len(docs) >= limit:
                break
    return docs


def docs_from_intel(path: Path, limit: int = 5000) -> list[Doc]:
    """Lê a base de threat-intel da Etapa 13 (JSONL encadeado; cada linha tem `record`)."""
    docs: list[Doc] = []
    if not path.is_file():
        return docs
    seen: dict[str, Doc] = {}
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                r = (json.loads(line).get("record")) or {}
            except json.JSONDecodeError:
                continue
            ident = r.get("ident")
            if not ident:
                continue
            text = " ".join([
                f"intel {r.get('source', '')}", f"{r.get('kind', '')} {ident}", r.get("title", ""),
                "cwe " + ",".join(r.get("cwe", [])), "mitre " + ",".join(r.get("mitre", [])),
                "tags " + ",".join(r.get("tags", [])),
            ])
            seen[f"intel:{r.get('source')}:{ident}"] = Doc(
                f"intel:{r.get('source')}:{ident}", "intel", text,
                {"source": r.get("source"), "kind": r.get("kind"), "ident": ident, "refs": r.get("refs", [])})
    docs = list(seen.values())[:limit]
    return docs


def docs_from_signatures(catalog_dir: Path) -> list[Doc]:
    docs: list[Doc] = []
    if not catalog_dir.is_dir():
        return docs
    for f in sorted(catalog_dir.glob("*.yaml")):
        fam = cat = cwe = mitre = None
        for line in f.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s.startswith("family:"):
                fam = s.split(":", 1)[1].strip()
            elif s.startswith("category:"):
                cat = s.split(":", 1)[1].strip().strip("'")
            elif s.startswith("cwe:"):
                cwe = s.split(":", 1)[1].strip()
            elif s.startswith("mitre:"):
                mitre = s.split(":", 1)[1].strip()
            if s.startswith("rules:"):
                break
        if fam:
            docs.append(Doc(f"signature:{fam}", "signature",
                            f"assinatura família {fam} categoria {cat} cwe {cwe} mitre {mitre}",
                            {"family": fam, "category": cat, "cwe": cwe, "mitre": mitre}))
    return docs


# ------------------------------- recuperador BM25 -------------------------------

class Retriever:
    def __init__(self, docs: list[Doc], k1: float = 1.5, b: float = 0.75):
        self.docs = docs
        self.k1, self.b = k1, b
        self._tokens = [_tok(d.text) for d in docs]
        self._len = [len(t) for t in self._tokens]
        self._avg = (sum(self._len) / len(self._len)) if self._len else 0.0
        self._df: dict[str, int] = {}
        for toks in self._tokens:
            for term in set(toks):
                self._df[term] = self._df.get(term, 0) + 1
        self._n = len(docs)

    def _idf(self, term: str) -> float:
        df = self._df.get(term, 0)
        if df == 0:
            return 0.0
        return math.log(1 + (self._n - df + 0.5) / (df + 0.5))

    def search(self, query: str, k: int = 5) -> list[tuple[Doc, float]]:
        q = _tok(query)
        scored: list[tuple[Doc, float]] = []
        for i, toks in enumerate(self._tokens):
            if not toks:
                continue
            tf: dict[str, int] = {}
            for t in toks:
                tf[t] = tf.get(t, 0) + 1
            score = 0.0
            for term in q:
                if term not in tf:
                    continue
                idf = self._idf(term)
                freq = tf[term]
                denom = freq + self.k1 * (1 - self.b + self.b * (self._len[i] / (self._avg or 1)))
                score += idf * (freq * (self.k1 + 1)) / (denom or 1)
            if score > 0:
                scored.append((self.docs[i], score))
        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:k]

    @staticmethod
    def from_sources(ocsf: Path | None = None, intel: Path | None = None,
                     catalog_dir: Path | None = None) -> "Retriever":
        docs: list[Doc] = []
        if ocsf:
            docs += docs_from_ocsf(ocsf)
        if intel:
            docs += docs_from_intel(intel)
        if catalog_dir:
            docs += docs_from_signatures(catalog_dir)
        return Retriever(docs)
