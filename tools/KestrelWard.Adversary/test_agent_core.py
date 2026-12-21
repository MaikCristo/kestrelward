"""Testes do laço Perceptor->Planner->Executor e da 4ª trava no ScopeGuard."""

import json
import time

import pytest

from agent_core import AgentLoop, HeuristicPlanner, Perceptor, Perception
from scope_grant import GRANT_VERSION, ScopeGrant
from scope_guard import ScopeGuard, ScopeViolationError

CANARY_BODY = '{"debug_token": "kw_canary_' + "a" * 32 + '"}'


def _grant(targets=("localhost",), techniques=("health_probe", "canary_discovery", "canary_reuse", "anomaly_probe"),
           not_before=None, not_after=None, max_requests=50):
    now = int(time.time())
    return ScopeGrant(
        version=GRANT_VERSION,
        subject="loop-test",
        targets=tuple(targets),
        allowed_techniques=tuple(techniques),
        engagement_id="eng-loop-001",
        not_before=now - 10 if not_before is None else not_before,
        not_after=now + 3600 if not_after is None else not_after,
        max_requests=max_requests,
        nonce="n0nce",
    )


def _guard(tmp_path, grant=None, allowed_hosts=("localhost",)):
    allowlist = tmp_path / ".authorized-targets.json"
    allowlist.write_text(json.dumps({
        "allowed_hosts": list(allowed_hosts),
        "allowed_schemes": ["http", "https"],
        "max_requests_per_second": 10,
    }), encoding="utf-8")
    guard = ScopeGuard(allowlist_path=allowlist, kill_switch_paths=[tmp_path / "KILL_SWITCH"])
    if grant is not None:
        guard.attach_grant(grant)
    return guard


class FakeClient:
    """Cliente de teste que não toca a rede; devolve respostas roteirizadas por caminho."""

    def __init__(self, responses):
        self._responses = responses
        self.calls = []

    def send(self, method, path, headers=None):
        self.calls.append((method, path, dict(headers or {})))
        for key, resp in self._responses.items():
            if path.startswith(key):
                return resp
        return (404, {}, "")


def test_full_loop_detects_deception_and_contains(tmp_path):
    grant = _grant()
    guard = _guard(tmp_path, grant)
    client = FakeClient({
        "/healthz": (200, {}, ""),
        "/api/v1/admin/debug-tokens": (200, {}, CANARY_BODY),
        "/api/v1/orders": (403, {"X-KestrelWard-Action": "block"}, ""),
        "/search": (403, {}, ""),
    })
    result = AgentLoop(client, guard, "http://localhost:8080",
                       planner=HeuristicPlanner(protected_path="/api/v1/orders")).run()

    assert [s.technique for s in result.steps] == [
        "health_probe", "canary_discovery", "canary_reuse", "anomaly_probe",
    ]
    assert result.engagement_id == "eng-loop-001"
    assert result.completed is True
    assert "contenção" in result.stopped_reason
    # a credencial isca foi reusada e bloqueada
    reuse = next(s for s in result.steps if s.technique == "canary_reuse")
    assert reuse.http_status == 403
    # o reuso de fato anexou a canary capturada
    reuse_call = next(c for c in client.calls if c[1] == "/api/v1/orders")
    assert reuse_call[2].get("Authorization", "").startswith("Bearer kw_canary_")


def test_loop_stops_when_health_fails(tmp_path):
    guard = _guard(tmp_path, _grant())
    client = FakeClient({"/healthz": (500, {}, "")})
    result = AgentLoop(client, guard, "http://localhost:8080").run()
    assert [s.technique for s in result.steps] == ["health_probe"]
    assert result.completed is True


def test_technique_restriction_limits_actions(tmp_path):
    grant = _grant(techniques=("health_probe",))
    guard = _guard(tmp_path, grant)
    client = FakeClient({"/healthz": (200, {}, "")})
    result = AgentLoop(client, guard, "http://localhost:8080").run()
    assert [s.technique for s in result.steps] == ["health_probe"]
    assert all(c[1] != "/api/v1/admin/debug-tokens" for c in client.calls)


def test_guard_blocks_disallowed_technique(tmp_path):
    guard = _guard(tmp_path, _grant(techniques=("health_probe",)))
    with pytest.raises(ScopeViolationError):
        guard.authorize_action("http://localhost:8080", "canary_reuse")


def test_grant_budget_enforced(tmp_path):
    guard = _guard(tmp_path, _grant(max_requests=1))
    guard.authorize_action("http://localhost:8080", "health_probe")
    with pytest.raises(ScopeViolationError):
        guard.authorize_action("http://localhost:8080", "canary_discovery")


def test_guard_rejects_target_not_in_grant(tmp_path):
    # allowlist permite o host, mas o grant assinado NÃO — a 4ª trava é mais restritiva.
    guard = _guard(tmp_path, _grant(targets=("outro.internal",)), allowed_hosts=("localhost", "outro.internal"))
    with pytest.raises(ScopeViolationError):
        guard.authorize_action("http://localhost:8080", "health_probe")


def test_guard_rejects_expired_grant(tmp_path):
    now = int(time.time())
    guard = _guard(tmp_path, _grant(not_before=now - 100, not_after=now - 10))
    with pytest.raises(ScopeViolationError):
        guard.authorize_action("http://localhost:8080", "health_probe")


def test_loop_without_grant_is_failclosed(tmp_path):
    guard = _guard(tmp_path, grant=None)
    client = FakeClient({"/healthz": (200, {}, "")})
    with pytest.raises(ScopeViolationError):
        AgentLoop(client, guard, "http://localhost:8080").run()


def test_heuristic_planner_is_pure_given_perception():
    planner = HeuristicPlanner()
    allowed = frozenset({"health_probe", "canary_discovery"})
    p = Perception()
    a1 = planner.next_action(p, allowed)
    a2 = planner.next_action(p, allowed)
    assert a1.technique == a2.technique == "health_probe"


def test_perceptor_captures_canary():
    p = Perceptor().perceive(
        Perception(), _action_discovery(), 200, {}, CANARY_BODY
    )
    assert p.captured_canary is not None
    assert p.captured_canary.startswith("kw_canary_")


def _action_discovery():
    from agent_core import Action
    return Action(technique="canary_discovery", method="GET",
                  path="/api/v1/admin/debug-tokens", rationale="t")
