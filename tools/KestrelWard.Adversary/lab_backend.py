"""
KestrelWard.Adversary: backend de LABORATÓRIO para provas locais (Etapa 10).

Simula, atrás do KestrelWard.Gateway, as três superfícies das técnicas de abuso de autenticação/API:

  - POST /api/auth/login   : aceita só a senha sintética de laboratório; qualquer outra recebe 401.
  - GET  /api/me           : exige Bearer com a assinatura sintética de laboratório; qualquer outra recebe 401
                             (simula a validação de assinatura que, na vida real, o backend faz com a chave do IdP).
  - GET  /api/orders/{id}  : só IDs múltiplos de 10 "pertencem" ao usuário (200); os demais recebem 403.

Cada requisição que CHEGA ao backend é registrada em JSONL (`--hits-log`) com método, caminho, status e o marcador
`kw_probe`. É assim que `auth_proof.py` prova que uma tentativa bloqueada pelo defensor nunca alcançou o backend.
Corpo, senha e token nunca são registrados.

Segurança: escuta SOMENTE em 127.0.0.1 (o endereço não é configurável). Não é um alvo, é um instrumento de medida.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

LAB_PASSWORD = "kw-lab-correct-password"
LAB_SIGNATURE = "kw-lab-valid-signature"
BIND_HOST = "127.0.0.1"


def _status_for(method: str, path: str, authorization: str, body: bytes) -> int:
    if method == "POST" and path.rstrip("/") == "/api/auth/login":
        try:
            data = json.loads(body or b"{}")
        except json.JSONDecodeError:
            return 400
        return 200 if isinstance(data, dict) and data.get("password") == LAB_PASSWORD else 401

    if method == "GET" and path.rstrip("/") == "/api/me":
        token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        parts = token.split(".")
        return 200 if len(parts) == 3 and parts[2] == LAB_SIGNATURE else 401

    if method == "GET" and path.startswith("/api/orders/"):
        tail = path[len("/api/orders/"):].strip("/")
        if tail.isdigit():
            return 200 if int(tail) % 10 == 0 else 403
        return 404

    if method == "GET" and path.startswith("/api/v1/orders"):
        return 200

    return 404


def make_handler(hits_log: Path | None, lock: threading.Lock):
    class LabHandler(BaseHTTPRequestHandler):
        server_version = "KestrelWardLab/1.0"

        def _handle(self) -> None:
            parts = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(length, 64 * 1024)) if length > 0 else b""
            status = _status_for(self.command, parts.path, self.headers.get("Authorization", ""), body)

            payload = b'{"ok":true}' if status < 400 else b'{"error":"denied"}'
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

            if hits_log is not None:
                probe = (parse_qs(parts.query).get("kw_probe") or [None])[0]
                record = {
                    "ts_ms": int(time.time() * 1000),
                    "method": self.command,
                    "path": parts.path,
                    "status": status,
                    "probe_id": probe,
                }
                with lock, hits_log.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record) + "\n")

        do_GET = _handle
        do_POST = _handle

        def log_message(self, fmt: str, *args) -> None:  # silencioso: o registro útil vai para o JSONL
            return

    return LabHandler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Backend de laboratório (127.0.0.1) para as provas da Etapa 10.")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--hits-log", type=Path, default=None, help="JSONL das requisições que chegaram ao backend.")
    args = parser.parse_args(argv)

    if args.hits_log is not None:
        args.hits_log.parent.mkdir(parents=True, exist_ok=True)

    server = ThreadingHTTPServer((BIND_HOST, args.port), make_handler(args.hits_log, threading.Lock()))
    print(f"[lab_backend] ouvindo em http://{BIND_HOST}:{args.port} (somente loopback)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
