"""Base de conhecimento de threat-intel: JSONL encadeado por hash (Etapa 13).

Cada linha é um `IntelRecord` com dois campos de integridade:
- `prev`: hash da linha anterior (ou 64 zeros na primeira);
- `hash`: SHA-256 de `prev + conteúdo material do registro`.

Assim como a auditoria do Responder (Etapa 11), isso dá uma trilha à prova de adulteração silenciosa: remover ou
editar uma linha quebra a cadeia, e `verify_chain` detecta.

A base é append-only e deduplicada por `key()` (fonte+tipo+id): reingerir o mesmo indicador só vira linha nova se o
`content_hash` mudou (a fonte atualizou algo). Nunca se grava segredo ou PII — só advisory público.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from intel_model import IntelRecord, record_from_json

GENESIS = "0" * 64


def _line_hash(prev: str, record: IntelRecord) -> str:
    return hashlib.sha256(f"{prev}|{record.content_hash()}".encode("utf-8")).hexdigest()


class IntelStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def _read_lines(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def tip(self) -> str:
        lines = self._read_lines()
        return lines[-1]["hash"] if lines else GENESIS

    def known_content_hashes(self) -> dict[str, str]:
        """key -> content_hash mais recente, para deduplicar."""
        latest: dict[str, str] = {}
        for ln in self._read_lines():
            rec = record_from_json(ln["record"])
            latest[rec.key()] = rec.content_hash()
        return latest

    def append(self, records: list[IntelRecord]) -> dict:
        """Acrescenta registros novos ou alterados. Retorna um resumo (added/unchanged)."""
        known = self.known_content_hashes()
        prev = self.tip()
        added = 0
        unchanged = 0
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as fh:
            for rec in records:
                if known.get(rec.key()) == rec.content_hash():
                    unchanged += 1
                    continue
                h = _line_hash(prev, rec)
                fh.write(json.dumps({"prev": prev, "hash": h, "record": rec.to_json()},
                                    ensure_ascii=False, sort_keys=True) + "\n")
                prev = h
                known[rec.key()] = rec.content_hash()
                added += 1
        return {"added": added, "unchanged": unchanged, "tip": prev}

    def all_records(self) -> list[IntelRecord]:
        return [record_from_json(ln["record"]) for ln in self._read_lines()]

    def latest_records(self) -> list[IntelRecord]:
        """Última versão de cada indicador (por key), preservando ordem de primeira aparição."""
        by_key: dict[str, IntelRecord] = {}
        for rec in self.all_records():
            by_key[rec.key()] = rec
        return list(by_key.values())

    def verify_chain(self) -> list[str]:
        """Retorna lista de problemas de integridade (vazia = cadeia íntegra)."""
        problems: list[str] = []
        prev = GENESIS
        for i, ln in enumerate(self._read_lines()):
            if ln.get("prev") != prev:
                problems.append(f"linha {i}: prev esperado {prev[:12]}…, veio {str(ln.get('prev'))[:12]}…")
            rec = record_from_json(ln["record"])
            expected = _line_hash(ln.get("prev", ""), rec)
            if ln.get("hash") != expected:
                problems.append(f"linha {i}: hash não confere (conteúdo adulterado?)")
            prev = ln.get("hash", "")
        return problems
