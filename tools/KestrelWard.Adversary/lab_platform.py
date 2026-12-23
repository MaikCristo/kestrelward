"""
KestrelWard.Adversary: plataforma de LABORATÓRIO para a prova local da Etapa 11 (contenção de workload).

Dois papéis, só em 127.0.0.1:

1. **API Admin v2 do Cloud Run simulada** (`/v2/...`): um serviço com duas revisões. O Responder lê o serviço, confere
   a revisão suspeita e manda o PATCH do tráfego. Cada mudança é registrada em JSONL (`--calls-log`) com o tráfego
   resultante, e o `etag` é conferido como na API real (concorrência otimista). É assim que a prova mede *quando* o
   isolamento aconteceu e *o que* ele mudou.

2. **Relay** (`/relay/v1/containment-requests`): o Gateway manda o pedido assinado para cá; o relay grava os bytes
   exatos e a assinatura (`--capture`) e repassa ao Responder. Simula um atacante na rede que capturou um pedido
   legítimo, para o Adversary tentar reutilizá-lo (replay) e adulterá-lo. Nada aqui é segredo: a assinatura não serve
   para outro corpo, e o nonce impede o reuso.

Não é um alvo, é um instrumento de medida. O endereço não é configurável.
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

BIND_HOST = "127.0.0.1"
SERVICE = "projects/kw-lab/locations/lab/services/lab-app"
OLD_REVISION = "lab-app-00001-old"
NEW_REVISION = "lab-app-00002-new"
SIGNATURE_HEADER = "X-KestrelWard-Containment-Signature"


def initial_service() -> dict:
    """Serviço típico: 100% na última revisão pronta (LATEST), que é a suspeita da prova."""
    return {
        "name": SERVICE,
        "etag": '"lab-1"',
        "latestReadyRevision": f"{SERVICE}/revisions/{NEW_REVISION}",
        "template": {"containers": [{"image": "lab.example/lab-app@sha256:0000"}]},
        "traffic": [{"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST", "percent": 100}],
    }


class PlatformState:
    def __init__(self, calls_log: Path | None, capture: Path | None, responder: str | None) -> None:
        self.service = initial_service()
        self.revisions = {OLD_REVISION, NEW_REVISION}
        self.calls_log = calls_log
        self.capture = capture
        self.responder = responder.rstrip("/") if responder else None
        self.lock = threading.Lock()
        self.etag_counter = 1

    def log(self, record: dict) -> None:
        if self.calls_log is None:
            return
        record = {"ts_ms": int(time.time() * 1000), **record}
        with self.lock, self.calls_log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")


def _relay_target_is_loopback(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


def make_handler(state: PlatformState):
    class Handler(BaseHTTPRequestHandler):
        server_version = "KestrelWardLabPlatform/1.0"

        def _send(self, status: int, payload: dict | list | None = None) -> None:
            body = json.dumps(payload if payload is not None else {}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> bytes:
            length = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(min(length, 256 * 1024)) if length > 0 else b""

        def do_GET(self) -> None:  # noqa: N802 (nome do http.server)
            path = urlsplit(self.path).path
            if path == f"/v2/{SERVICE}":
                with state.lock:
                    snapshot = copy.deepcopy(state.service)
                state.log({"method": "GET", "path": path})
                return self._send(200, snapshot)
            prefix = f"/v2/{SERVICE}/revisions/"
            if path.startswith(prefix):
                return self._send(200 if path[len(prefix):] in state.revisions else 404, {})
            if path == "/lab/state":
                with state.lock:
                    return self._send(200, {"traffic": state.service["traffic"], "etag": state.service["etag"]})
            return self._send(404, {})

        def do_PATCH(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path != f"/v2/{SERVICE}":
                return self._send(404, {})
            try:
                incoming = json.loads(self._body() or b"{}")
            except json.JSONDecodeError:
                return self._send(400, {"error": "invalid json"})
            with state.lock:
                if incoming.get("etag") != state.service["etag"]:
                    status, payload = 412, {"error": "etag mismatch"}
                elif incoming.get("template") != state.service["template"]:
                    status, payload = 400, {"error": "template must be sent unchanged"}
                else:
                    state.etag_counter += 1
                    state.service["traffic"] = incoming.get("traffic", [])
                    state.service["etag"] = f'"lab-{state.etag_counter}"'
                    status, payload = 200, {"name": f"operations/lab-op-{state.etag_counter}"}
                traffic_after = copy.deepcopy(state.service["traffic"])
            state.log({"method": "PATCH", "path": path, "status": status, "traffic_after": traffic_after})
            return self._send(status, payload)

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path != "/relay/v1/containment-requests" or state.responder is None:
                return self._send(404, {})
            body = self._body()
            signature = self.headers.get(SIGNATURE_HEADER, "")
            status, response = 502, b'{"code":"relay_error"}'
            try:
                req = Request(
                    f"{state.responder}/v1/containment-requests",
                    data=body,
                    method="POST",
                    headers={"Content-Type": "application/json", SIGNATURE_HEADER: signature},
                )
                with urlopen(req, timeout=10) as resp:
                    status, response = resp.status, resp.read()
            except HTTPError as err:
                status, response = err.code, err.read() if err.fp else b"{}"
            except URLError:
                pass
            if state.capture is not None:
                record = {
                    "ts_ms": int(time.time() * 1000),
                    "body": body.decode("utf-8", errors="replace"),
                    "signature": signature,
                    "responder_status": status,
                    "responder_response": response.decode("utf-8", errors="replace"),
                }
                with state.lock, state.capture.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record) + "\n")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, fmt: str, *args) -> None:  # silencioso: o registro útil vai para o JSONL
            return

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plataforma de laboratório (Cloud Run v2 simulado + relay), só 127.0.0.1.")
    parser.add_argument("--port", type=int, default=5100)
    parser.add_argument("--calls-log", type=Path, default=None, help="JSONL das chamadas à API simulada.")
    parser.add_argument("--capture", type=Path, default=None, help="JSONL dos pedidos assinados que passaram pelo relay.")
    parser.add_argument("--responder", default=None, help="URL do Responder (só loopback) para o relay.")
    args = parser.parse_args(argv)

    if args.responder and not _relay_target_is_loopback(args.responder):
        print("[lab_platform] --responder precisa ser loopback (laboratório).", file=sys.stderr)
        return 2
    for path in (args.calls_log, args.capture):
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)

    state = PlatformState(args.calls_log, args.capture, args.responder)
    server = ThreadingHTTPServer((BIND_HOST, args.port), make_handler(state))
    print(f"[lab_platform] ouvindo em http://{BIND_HOST}:{args.port} (somente loopback)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
