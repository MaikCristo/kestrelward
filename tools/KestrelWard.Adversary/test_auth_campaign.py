"""Testes da Etapa 10: campanhas de abuso de autenticação/API, backend de laboratório e auth_proof."""

import base64
import json
import time

import pytest

from agent_core import AgentLoop, HeuristicPlanner
from auth_campaign import (
    AUTH_TECHNIQUES,
    SYNTHETIC_DOMAIN,
    build_bruteforce,
    build_enumeration,
    build_jwt_forgery,
    synthetic_jwt,
)
from auth_proof import PRIVACY_CANARIES, analyze, to_markdown
from lab_backend import LabSecrets, _status_for
from scope_grant import KNOWN_TECHNIQUES
from scope_guard import ScopeViolationError
from test_agent_core import _grant, _guard


class BodyClient:
    """Cliente falso que aceita corpo e devolve 401 para tudo (exceto /healthz)."""

    def __init__(self):
        self.calls = []

    def send(self, method, path, headers=None, body=None):
        self.calls.append((method, path, dict(headers or {}), body))
        return (200, {}, "") if path.startswith("/healthz") else (401, {}, "")


def _decode(segment: str) -> dict:
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def test_techniques_are_registered_in_the_grant_schema():
    assert set(AUTH_TECHNIQUES) <= KNOWN_TECHNIQUES


def test_bruteforce_uses_only_synthetic_accounts_and_passwords():
    probes = build_bruteforce("/api/auth/login", guesses=16, stuffing_accounts=6)
    assert len(probes) == 22
    for p in probes:
        assert p.method == "POST" and p.technique == "auth_bruteforce"
        assert p.json_body["email"].endswith("@" + SYNTHETIC_DOMAIN)
        assert p.json_body["email"].startswith("kw-synthetic-")
        assert p.json_body["password"].startswith("kw-synthetic-")
    targets = {p.json_body["email"] for p in probes if p.probe_id.startswith("ab-bf-")}
    assert len(targets) == 1, "força bruta: uma só conta"
    assert len({p.json_body["email"] for p in probes if p.probe_id.startswith("ab-cs-")}) == 6


def test_jwt_forgery_tokens_are_synthetic_and_cover_each_attack():
    probes = build_jwt_forgery("/api/me", int(time.time()))
    by_id = {p.probe_id: p for p in probes}
    none_header = _decode(by_id["ab-jwt-none"].bearer.split(".")[0])
    assert none_header["alg"] == "none" and by_id["ab-jwt-none"].bearer.endswith(".")
    assert _decode(by_id["ab-jwt-kid"].bearer.split(".")[0])["kid"].startswith("../")
    assert SYNTHETIC_DOMAIN in _decode(by_id["ab-jwt-jku"].bearer.split(".")[0])["jku"]
    sig_probes = [p for p in probes if p.probe_id.startswith("ab-jwt-sig-")]
    assert len(sig_probes) == 6
    assert len({p.bearer for p in sig_probes}) == 6, "tokens distintos (forja, não replay)"
    lab = LabSecrets.generate()
    assert all(_status_for("GET", "/api/me", "Bearer " + p.bearer, b"", lab) == 401 for p in probes), \
        "nenhum token passa na validação"


def test_enumeration_requires_id_placeholder():
    probes = build_enumeration("/api/orders/{id}", start_id=1001, count=5)
    assert [p.path for p in probes] == [f"/api/orders/{n}" for n in range(1001, 1006)]
    with pytest.raises(ValueError):
        build_enumeration("/api/orders")


def test_planner_runs_only_granted_auth_techniques_and_sends_bodies(tmp_path):
    grant = _grant(techniques=("health_probe", "auth_bruteforce"), max_requests=200)
    guard = _guard(tmp_path, grant)
    client = BodyClient()
    planner = HeuristicPlanner(
        auth_probes=build_bruteforce("/api/auth/login", guesses=3, stuffing_accounts=1)
        + build_jwt_forgery("/api/me", int(time.time()))
        + build_enumeration("/api/orders/{id}", count=3),
    )
    result = AgentLoop(client, guard, "http://localhost:8080", planner=planner, max_steps=50).run()

    techniques = [s.technique for s in result.steps]
    assert techniques == ["health_probe"] + ["auth_bruteforce"] * 4
    login_calls = [c for c in client.calls if c[0] == "POST"]
    assert len(login_calls) == 4
    for _, path, headers, body in login_calls:
        assert path.startswith("/api/auth/login?kw_probe=ab-")
        assert headers["Content-Type"] == "application/json"
        assert json.loads(body)["email"].endswith(SYNTHETIC_DOMAIN)


def test_guard_rejects_auth_technique_outside_grant(tmp_path):
    guard = _guard(tmp_path, _grant(techniques=("health_probe",)))
    with pytest.raises(ScopeViolationError):
        guard.authorize_action("http://localhost:8080", "jwt_forgery")


def test_jwt_probes_send_bearer_header(tmp_path):
    guard = _guard(tmp_path, _grant(techniques=("health_probe", "jwt_forgery"), max_requests=50))
    client = BodyClient()
    planner = HeuristicPlanner(auth_probes=build_jwt_forgery("/api/me", int(time.time()), invalid_signatures=1))
    AgentLoop(client, guard, "http://localhost:8080", planner=planner, max_steps=20).run()
    bearer_calls = [c for c in client.calls if c[1].startswith("/api/me")]
    assert len(bearer_calls) == 4
    assert all(c[2]["Authorization"].startswith("Bearer ey") for c in bearer_calls)


def test_lab_backend_semantics():
    lab = LabSecrets.generate()
    ok_body = json.dumps({"email": "x@example.test", "password": lab.password}).encode()
    assert _status_for("POST", "/api/auth/login", "", ok_body, lab) == 200
    assert _status_for("POST", "/api/auth/login", "", b'{"password":"nope"}', lab) == 401
    assert _status_for("POST", "/api/auth/login", "", b'{"password":123}', lab) == 401
    assert _status_for("POST", "/api/auth/login", "", b"{broken", lab) == 400
    valid = synthetic_jwt({"alg": "RS256"}, {"sub": "s"}, signature=lab.signature)
    assert _status_for("GET", "/api/me", "Bearer " + valid, b"", lab) == 200
    assert _status_for("GET", "/api/me", "Bearer " + synthetic_jwt({"alg": "RS256"}, {"sub": "s"}), b"", lab) == 401
    assert _status_for("GET", "/api/orders/30", "", b"", lab) == 200
    assert _status_for("GET", "/api/orders/31", "", b"", lab) == 403


def test_lab_secrets_are_ephemeral_and_redacted(monkeypatch):
    monkeypatch.delenv("KW_LAB_PASSWORD", raising=False)
    monkeypatch.delenv("KW_LAB_SIGNATURE", raising=False)
    a, b = LabSecrets.from_env_or_random(), LabSecrets.from_env_or_random()
    assert a.password != b.password and a.signature != b.signature
    assert len(a.password) >= 24 and a.password not in repr(a) and a.signature not in str(a)
    monkeypatch.setenv("KW_LAB_PASSWORD", "from-env-only")
    assert LabSecrets.from_env_or_random().password == "from-env-only"


def _agent(technique, ids, statuses=None):
    return {
        "engagement_id": "eng-test",
        "steps": [
            {"technique": technique, "probe_id": pid, "http_status": (statuses or {}).get(pid, 404)} for pid in ids
        ],
    }


def _evt(pid, signals=(), action="Allowed", response_action=None, path="/api/auth/login"):
    evt = {
        "class_uid": 4002,
        "action": action,
        "http_request": {"url_path": path, "query_sanitized": f"?kw_probe={pid}"},
        "engagement": {"engagement_id": "eng-test", "verified": True},
    }
    if signals:
        evt["auth_abuse"] = {"signals": list(signals), "cwes": ["CWE-307"]}
    if response_action:
        evt["response"] = {"action": response_action}
    return json.dumps(evt)


def test_proof_passes_when_blocked_without_leaks():
    ids = [f"ab-bf-{i:02d}" for i in range(1, 15)]
    ocsf = [_evt(pid) for pid in ids[:9]]
    ocsf.append(_evt(ids[9], ["KW-AUTH-BRUTEFORCE"]))
    ocsf += [_evt(pid, ["KW-AUTH-BRUTEFORCE"], "Blocked", "block_request") for pid in ids[10:13]]
    ocsf.append(_evt(ids[13], ["KW-AUTH-BRUTEFORCE"], "Blocked", "contain_actor"))
    hits = [json.dumps({"probe_id": pid, "status": 401}) for pid in ids[:10]]

    report = analyze(_agent("auth_bruteforce", ids), ocsf, hits, "eng-test", require_enforce=True)
    t = report.techniques[0]
    assert (t.detected_at, t.first_block_at, t.reached_backend, t.leaks, t.contained) == (10, 11, 10, [], True)
    assert report.passed
    assert "PASSOU" in to_markdown(report, "eng-test")


def test_proof_fails_on_leak_after_block():
    ids = ["ab-jwt-none", "ab-jwt-kid"]
    ocsf = [_evt(ids[0], ["KW-AUTH-JWT-NONE"], "Blocked", path="/api/me"), _evt(ids[1], ["KW-AUTH-JWT-KID-INJECTION"], path="/api/me")]
    hits = [json.dumps({"probe_id": "ab-jwt-kid", "status": 401})]
    report = analyze(_agent("jwt_forgery", ids), ocsf, hits, "eng-test", require_enforce=True)
    assert report.techniques[0].leaks == ["ab-jwt-kid"]
    assert not report.passed


def test_proof_fails_when_nothing_detected():
    ids = [f"ab-enum-{n:03d}" for n in range(5)]
    report = analyze(_agent("api_enumeration", ids), [_evt(p, path="/api/orders/1") for p in ids], [], "eng-test")
    assert not report.passed


def test_monitor_proof_accepts_detection_without_block():
    ids = ["ab-jwt-none"]
    report = analyze(_agent("jwt_forgery", ids), [_evt(ids[0], ["KW-AUTH-JWT-NONE"], "WouldBlock")], [], "eng-test")
    assert report.passed
    assert not analyze(_agent("jwt_forgery", ids), [_evt(ids[0], ["KW-AUTH-JWT-NONE"], "WouldBlock")], [], "eng-test",
                       require_enforce=True).passed


def test_proof_fails_if_synthetic_secret_leaks_into_telemetry():
    ids = ["ab-jwt-none"]
    leaked = json.loads(_evt(ids[0], ["KW-AUTH-JWT-NONE"], "Blocked"))
    leaked["http_request"]["headers"] = {"x-debug": PRIVACY_CANARIES[2] + "-01"}
    report = analyze(_agent("jwt_forgery", ids), [json.dumps(leaked)], [], "eng-test")
    assert report.privacy_leaks and not report.passed


def test_proof_ignores_other_engagements():
    ids = ["ab-jwt-none"]
    other = json.loads(_evt(ids[0], ["KW-AUTH-JWT-NONE"], "Blocked"))
    other["engagement"]["engagement_id"] = "eng-other"
    assert not analyze(_agent("jwt_forgery", ids), [json.dumps(other)], [], "eng-test").passed
