"""
KestrelWard.Adversary: backend de LABORATÓRIO para provas locais (Etapa 10).

Simula, atrás do KestrelWard.Gateway, as três superfícies das técnicas de abuso de autenticação/API:

  - POST /api/auth/login   : aceita só a senha sintética de laboratório; qualquer outra recebe 401.
  - GET  /api/me           : exige Bearer com a assinatura sintética de laboratório; qualquer outra recebe 401
                             (simula a validação de assinatura que, na vida real, o backend faz com a chave do IdP).
  - GET  /api/orders/{id}  : só IDs múltiplos de 10 "pertencem" ao usuário (200); os demais recebem 403.
  - GET/POST /uploads/kw-synthetic-shell.php : Etapa 11, "web shell" simulada (200, corpo inerte). Não executa nada:
                             só reproduz o que a borda vê quando um script plantado na pasta de uploads responde.

Cada requisição que CHEGA ao backend é registrada em JSONL (`--hits-log`) com método, caminho, status e o marcador
`kw_probe`. É assim que `auth_proof.py` prova que uma tentativa bloqueada pelo defensor nunca alcançou o backend.
Corpo, senha e token nunca são registrados.

Segurança: escuta SOMENTE em 127.0.0.1 (o endereço não é configurável). Não é um alvo, é um instrumento de medida.

Sem segredos no código: a senha e a assinatura de laboratório são geradas ao acaso a cada execução (`secrets`), nunca
impressas nem registradas. Nenhuma prova precisa conhecê-las: o adversário só envia palpites e tokens inválidos. Quem
quiser um valor fixo para depurar passa por variável de ambiente (KW_LAB_PASSWORD / KW_LAB_SIGNATURE), fora do repo.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

BIND_HOST = "127.0.0.1"
WEB_SHELL_PATH = "/uploads/kw-synthetic-shell.php"


@dataclass(frozen=True)
class LabSecrets:
    """Credenciais efêmeras do laboratório: existem só na memória do processo."""

    password: str
    signature: str

    @staticmethod
    def generate() -> "LabSecrets":
        return LabSecrets(password=secrets.token_urlsafe(24), signature=secrets.token_urlsafe(24))

    @staticmethod
    def from_env_or_random() -> "LabSecrets":
        rnd = LabSecrets.generate()
        return LabSecrets(
            password=os.environ.get("KW_LAB_PASSWORD") or rnd.password,
            signature=os.environ.get("KW_LAB_SIGNATURE") or rnd.signature,
        )

    def __repr__(self) -> str:  # nunca vaza em traceback/print
        return "LabSecrets(<redacted>)"


def _same(a: object, b: str) -> bool:
    return isinstance(a, str) and hmac.compare_digest(a.encode(), b.encode())


def _status_for(method: str, path: str, authorization: str, body: bytes, lab: LabSecrets) -> int:
    if method == "POST" and path.rstrip("/") == "/api/auth/login":
        try:
            data = json.loads(body or b"{}")
        except json.JSONDecodeError:
            return 400
        return 200 if isinstance(data, dict) and _same(data.get("password"), lab.password) else 401

    if method == "GET" and path.rstrip("/") == "/api/me":
        token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
        parts = token.split(".")
        return 200 if len(parts) == 3 and _same(parts[2], lab.signature) else 401

    if method == "GET" and path.startswith("/api/orders/"):
        tail = path[len("/api/orders/"):].strip("/")
        if tail.isdigit():
            return 200 if int(tail) % 10 == 0 else 403
        return 404

    if method == "GET" and path.startswith("/api/v1/orders"):
        return 200

    if method in ("GET", "POST") and path == WEB_SHELL_PATH:
        return 200

    # Etapa 12: rotas inertes para a prova de flood L7. "/produtos" é uma página comum; "/api/reports/*" é uma rota
    # "cara" de relatório. Só devolvem 200 para o flood ter o que martelar; não fazem trabalho de verdade.
    if method == "GET" and (path == "/produtos" or path.startswith("/api/reports")):
        return 200

    return 404


def _load_json(body: bytes) -> dict | None:
    try:
        data = json.loads(body or b"{}")
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def business_response(
    method: str,
    path: str,
    body: bytes,
    headers,
    store: dict,
    store_lock: threading.Lock,
    lab: LabSecrets,
) -> tuple[int, str] | None:
    """
    Endpoints de LÓGICA DE NEGÓCIO (Etapa 17), com as travas que são do APP — não da borda. Cada um devolve
    `(status, applock)`, onde `applock` é o marcador honesto do que a trava do app fez (vai para o hits-log; o
    `applogic_proof.py` o lê para provar que a trava segurou). Devolve `None` quando a rota não é de negócio.

    A borda (KestrelWard) pode SINALIZAR alguns desses ataques (ex.: mass-assignment vira assinatura no corpo), mas
    quem DECIDE é o app: a borda não conhece o preço certo, a regra do cupom nem a chave do PSP.
    """
    rstrip = path.rstrip("/")

    # Mass-assignment: o cadastro ignora qualquer campo privilegiado no corpo e força role=user.
    if method == "POST" and rstrip == "/api/register":
        data = _load_json(body)
        if data is None:
            return (400, "register:bad_json")
        privileged = any(k.lower() in ("role", "roles", "is_admin", "isadmin", "admin") for k in data.keys())
        # A trava: o papel do novo usuário é SEMPRE 'user', não importa o que veio no corpo.
        return (200, "mass_assignment:forced_role_user" if privileged else "register:ok")

    # Valor negativo/absurdo: o pedido valida quantidade e preço; a borda não sabe o preço certo.
    if method == "POST" and rstrip == "/api/orders":
        data = _load_json(body)
        if data is None:
            return (400, "orders:bad_json")
        qty = data.get("quantity")
        price = data.get("price")
        bad_qty = not isinstance(qty, int) or isinstance(qty, bool) or qty <= 0
        bad_price = price is not None and (isinstance(price, bool) or not isinstance(price, (int, float)) or price < 0)
        if bad_qty or bad_price:
            return (400, "negative_value:rejected")
        return (201, "orders:created")

    # Race de cupom: uso ÚNICO garantido pelo app (lock + estado), não pela borda.
    if method == "POST" and rstrip == "/api/coupons/redeem":
        data = _load_json(body)
        if data is None or not isinstance(data.get("code"), str) or not data["code"]:
            return (400, "coupon:bad_request")
        code = data["code"]
        with store_lock:
            used = store.setdefault("coupons", set())
            if code in used:
                return (409, "coupon:already_used")
            used.add(code)
            return (200, "coupon:redeemed")

    # Bypass de pagamento: o webhook exige assinatura HMAC válida do PSP (chave sintética do lab).
    if method == "POST" and rstrip == "/api/payments/webhook":
        provided = headers.get("X-KW-Signature", "") if headers is not None else ""
        expected = hmac.new(lab.signature.encode(), body, hashlib.sha256).hexdigest()
        if isinstance(provided, str) and hmac.compare_digest(provided, expected):
            return (200, "webhook:verified")
        return (401, "payment_webhook:bad_signature")

    return None


def make_handler(
    hits_log: Path | None,
    lock: threading.Lock,
    lab: LabSecrets,
    store: dict | None = None,
    store_lock: threading.Lock | None = None,
):
    effective_store = store if store is not None else {}
    effective_store_lock = store_lock if store_lock is not None else threading.Lock()

    class LabHandler(BaseHTTPRequestHandler):
        server_version = "KestrelWardLab/1.0"

        def _handle(self) -> None:
            parts = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(length, 64 * 1024)) if length > 0 else b""

            applock: str | None = None
            business = business_response(
                self.command, parts.path, body, self.headers, effective_store, effective_store_lock, lab)
            if business is not None:
                status, applock = business
            else:
                status = _status_for(self.command, parts.path, self.headers.get("Authorization", ""), body, lab)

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
                    "applock": applock,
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

    server = ThreadingHTTPServer(
        (BIND_HOST, args.port),
        make_handler(args.hits_log, threading.Lock(), LabSecrets.from_env_or_random(), {}, threading.Lock()))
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
