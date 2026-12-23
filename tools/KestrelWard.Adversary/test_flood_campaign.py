"""Testes da Etapa 12: gerador de flood L7 (tetos rígidos, 5ª trava) e relatório de prova."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from scope_grant import GRANT_VERSION, KNOWN_TECHNIQUES, ScopeGrant
from scope_guard import ScopeGuard, ScopeViolationError
from flood_campaign import PROFILES, run_flood
from flood_proof import analyze, to_markdown


def _grant(targets=("127.0.0.1",), techniques=("l7_flood",), max_requests=5000):
    now = int(time.time())
    return ScopeGrant(
        version=GRANT_VERSION, subject="flood-test", targets=tuple(targets),
        allowed_techniques=tuple(techniques), engagement_id="eng-flood-001",
        not_before=now - 10, not_after=now + 3600, max_requests=max_requests, nonce="n0nce",
    )


def _guard(tmp_path, grant=None, allowed_hosts=("127.0.0.1",), rps=1000):
    allowlist = tmp_path / ".authorized-targets.json"
    allowlist.write_text(json.dumps({
        "allowed_hosts": list(allowed_hosts),
        "allowed_schemes": ["http", "https"],
        "max_requests_per_second": rps,
    }), encoding="utf-8")
    guard = ScopeGuard(allowlist_path=allowlist, kill_switch_paths=[tmp_path / "KILL_SWITCH"])
    if grant is not None:
        guard.attach_grant(grant)
    return guard


def test_flood_is_a_known_technique():
    assert "l7_flood" in KNOWN_TECHNIQUES


def test_authorize_flood_clamps_to_hard_ceilings(tmp_path):
    guard = _guard(tmp_path, _grant())
    # Pede muito acima dos tetos; precisa ser cortado.
    rps, seconds, planned = guard.authorize_flood("http://127.0.0.1:18090", rps=100_000, seconds=100_000)
    assert rps == ScopeGuard.FLOOD_MAX_RPS
    assert seconds == ScopeGuard.FLOOD_MAX_SECONDS
    assert planned <= ScopeGuard.FLOOD_MAX_REQUESTS


def test_authorize_flood_refuses_public_target(tmp_path):
    guard = _guard(tmp_path, _grant(targets=("example.com",)), allowed_hosts=("example.com",))
    with pytest.raises(ScopeViolationError, match="loopback"):
        guard.authorize_flood("http://example.com", rps=10, seconds=1)


def test_authorize_flood_refuses_without_technique(tmp_path):
    guard = _guard(tmp_path, _grant(techniques=("health_probe",)))
    with pytest.raises(ScopeViolationError, match="l7_flood"):
        guard.authorize_flood("http://127.0.0.1:18090", rps=10, seconds=1)


def test_authorize_flood_reserves_budget(tmp_path):
    grant = _grant(max_requests=50)
    guard = _guard(tmp_path, grant)
    rps, seconds, planned = guard.authorize_flood("http://127.0.0.1:1", rps=100, seconds=10)
    assert planned == 50, "o orçamento do grant limita o total planejado"
    # Esgotado: uma nova ação qualquer é recusada.
    with pytest.raises(ScopeViolationError, match="[Oo]rçamento"):
        guard.authorize_action("http://127.0.0.1:1", "l7_flood")


def test_profiles_have_expected_signals():
    assert PROFILES["burst"]["expect"] == ["KW-L7-BURST"]
    assert "KW-L7-SUSTAINED" in PROFILES["sustained"]["expect"]
    assert PROFILES["route-hammer"]["expect"] == ["KW-L7-ROUTE-HAMMER"]


class _CountingHandler(BaseHTTPRequestHandler):
    hits = 0
    lock = threading.Lock()

    def do_GET(self):  # noqa: N802
        with _CountingHandler.lock:
            _CountingHandler.hits += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):  # silencia o log do servidor de teste
        pass


@pytest.fixture()
def lab_server():
    _CountingHandler.hits = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), _CountingHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_run_flood_sends_bounded_burst_against_loopback(tmp_path, lab_server):
    guard = _guard(tmp_path, _grant())
    result = run_flood(guard, lab_server, "burst", rps=50, seconds=1, path="/produtos")
    assert result.sent_requests > 0
    assert result.sent_requests == result.planned_requests
    assert result.planned_requests <= ScopeGuard.FLOOD_MAX_REQUESTS
    assert result.status_counts.get("200", 0) >= 1
    assert result.elapsed_seconds < 10
    assert _CountingHandler.hits == result.sent_requests


def test_run_flood_aborts_on_kill_switch(tmp_path, lab_server):
    guard = _guard(tmp_path, _grant())
    (tmp_path / "KILL_SWITCH").write_text("stop", encoding="utf-8")
    result = run_flood(guard, lab_server, "burst", rps=50, seconds=2, path="/")
    assert result.aborted_kill_switch is True
    assert result.sent_requests == 0


def test_proof_passes_when_signals_and_containment_present():
    campaigns = [{
        "profile": "burst", "expected_signals": ["KW-L7-BURST"], "sent_requests": 120,
        "status_counts": {"200": 40, "404": 80}, "contained": True, "first_contained_ms": 350,
        "aborted_kill_switch": False,
    }]
    ocsf = [
        {"class_uid": 4002, "l7_flood": {"signals": ["KW-L7-BURST"], "actor_requests_in_window": 60}},
        {"class_uid": 2004, "finding_info": {"rule_id": "KW-RESPONSE-CONTAINED"}},
    ]
    report = analyze(campaigns, ocsf, secrets_to_hide=["s3cr3t"])
    assert report.passed, to_markdown(report)
    md = to_markdown(report)
    assert "PASSOU" in md and "350 ms" in md


def test_proof_fails_when_expected_signal_missing():
    campaigns = [{
        "profile": "route-hammer", "expected_signals": ["KW-L7-ROUTE-HAMMER"], "sent_requests": 20,
        "status_counts": {"200": 20}, "contained": False, "first_contained_ms": None, "aborted_kill_switch": False,
    }]
    report = analyze(campaigns, [{"class_uid": 4002, "l7_flood": {"signals": ["KW-L7-BURST"]}}], secrets_to_hide=[])
    assert not report.passed


def test_proof_flags_secret_leak_in_telemetry():
    campaigns = [{
        "profile": "burst", "expected_signals": ["KW-L7-BURST"], "sent_requests": 10,
        "status_counts": {"404": 10}, "contained": True, "first_contained_ms": 10, "aborted_kill_switch": False,
    }]
    ocsf = [
        {"class_uid": 4002, "l7_flood": {"signals": ["KW-L7-BURST"]}},
        {"class_uid": 2004, "finding_info": {"rule_id": "KW-RESPONSE-CONTAINED"}, "leak": "topsecret"},
    ]
    report = analyze(campaigns, ocsf, secrets_to_hide=["topsecret"])
    assert not report.passed and report.hygiene_leaks
