"""Testes das técnicas response_campaign / xff_spoof (Etapa 9) e do relatório response_proof."""

import json

import pytest

from agent_core import AgentLoop, HeuristicPlanner
from response_campaign import (
    CAMPAIGN_FAMILIES,
    FOLLOWUP_PROBE_ID,
    build_campaign,
    validate_decoy_ip,
)
from response_proof import analyze, to_markdown
from scope_grant import KNOWN_TECHNIQUES
from scope_guard import ScopeViolationError
from signature_corpus import PROBE_MARKER_PARAM, SignatureProbe, load_corpus
from test_agent_core import FakeClient, _grant, _guard

CORPUS = (
    SignatureProbe("sqli-a", "KW-SIG-SQLI", "/s?q=1%20UNION%20SELECT%201"),
    SignatureProbe("sqli-b", "KW-SIG-SQLI", "/s?q=sleep(5)"),
    SignatureProbe("cmdi-a", "KW-SIG-CMDI", "/r?c=;id"),
    SignatureProbe("xss-a", "KW-SIG-XSS", "/x?q=<script>"),
)


def test_new_techniques_are_known():
    assert {"response_campaign", "xff_spoof"} <= KNOWN_TECHNIQUES


def test_campaign_takes_first_probe_per_family_in_order_with_prefix():
    campaign = build_campaign(CORPUS)
    assert [p.probe_id for p in campaign] == ["rc-sqli-a", "rc-cmdi-a"]
    assert all(p.family in CAMPAIGN_FAMILIES for p in campaign)


def test_shipped_corpus_covers_every_campaign_family():
    campaign = build_campaign(load_corpus())
    assert {p.family for p in campaign} == set(CAMPAIGN_FAMILIES)


@pytest.mark.parametrize("ip", ["192.0.2.123", "198.51.100.7", "203.0.113.250", "2001:db8::1"])
def test_decoy_accepts_only_documentation_ranges(ip):
    assert validate_decoy_ip(ip) == ip


@pytest.mark.parametrize("ip", ["8.8.8.8", "10.0.0.1", "127.0.0.1", "not-an-ip", "2606:4700::1111"])
def test_decoy_rejects_real_or_private_ips(ip):
    with pytest.raises(ValueError):
        validate_decoy_ip(ip)


def test_campaign_then_clean_followup_with_spoofed_xff(tmp_path):
    grant = _grant(techniques=("response_campaign", "xff_spoof"), max_requests=20)
    guard = _guard(tmp_path, grant)
    client = FakeClient({"/s": (404, {}, ""), "/r": (404, {}, ""), "/api/v1/orders": (404, {}, "")})
    planner = HeuristicPlanner(campaign_probes=build_campaign(CORPUS), decoy_ip="192.0.2.123")

    result = AgentLoop(client, guard, "http://localhost:8080", planner=planner, max_steps=10).run()

    assert [s.probe_id for s in result.steps] == ["rc-sqli-a", "rc-cmdi-a", FOLLOWUP_PROBE_ID]
    attack_calls = [c for c in client.calls if "rc-" in c[1] and FOLLOWUP_PROBE_ID not in c[1]]
    assert all(c[2].get("X-Forwarded-For") == "192.0.2.123" for c in attack_calls)
    followup = [c for c in client.calls if FOLLOWUP_PROBE_ID in c[1]][0]
    assert "X-Forwarded-For" not in followup[2], "a requisição limpa sai sem cabeçalho forjado"
    assert result.completed


def test_without_xff_spoof_grant_no_header_is_forged(tmp_path):
    grant = _grant(techniques=("response_campaign",), max_requests=20)
    guard = _guard(tmp_path, grant)
    client = FakeClient({"/s": (404, {}, ""), "/r": (404, {}, ""), "/api/v1/orders": (200, {}, "")})
    planner = HeuristicPlanner(campaign_probes=build_campaign(CORPUS), decoy_ip="192.0.2.123")

    AgentLoop(client, guard, "http://localhost:8080", planner=planner, max_steps=10).run()

    assert all("X-Forwarded-For" not in c[2] for c in client.calls)


def test_guard_rejects_action_whose_extra_technique_is_not_granted(tmp_path):
    guard = _guard(tmp_path, _grant(techniques=("response_campaign",)))
    with pytest.raises(ScopeViolationError):
        guard.authorize_action("http://localhost:8080", "response_campaign", ("xff_spoof",))


# ---------------------------------------------------------------- response_proof

def _evt(probe, ip="203.0.113.9", t=0, action="Blocked", resp_action="block_request", mode="enforce",
         class_uid=4002, eng="eng-9", rule_id="KW-SIG-SQLI"):
    evt = {
        "class_uid": class_uid,
        "time": 1_000_000 + t,
        "action": action,
        "severity": "High",
        "src_endpoint": {"ip": ip},
        "http_request": {"url_path": "/s", "query_sanitized": f"?q=1&{PROBE_MARKER_PARAM}={probe}" if probe else ""},
        "engagement": {"engagement_id": eng},
        "finding_info": {"rule_id": rule_id, "title": "t"},
    }
    if resp_action:
        evt["response"] = {"mode": mode, "action": resp_action, "enforced": mode == "enforce"}
    return json.dumps(evt)


def test_proof_passes_when_contained_without_leaks():
    lines = [
        _evt("rc-sqli-a", t=0),
        _evt("rc-sqli-a", t=1, class_uid=2004, rule_id="KW-RESPONSE-REQUEST-BLOCKED"),
        _evt("rc-cmdi-a", t=100),
        _evt("rc-ssrf-a", t=200, resp_action="contain_actor"),
        _evt("rc-ssrf-a", t=201, class_uid=2004, rule_id="KW-RESPONSE-ACTOR-CONTAINED"),
        _evt("other", eng="eng-outro", ip="203.0.113.50", action="Allowed", resp_action=None),
    ]
    transcript = {"steps": [{"technique": "response_campaign", "probe_id": FOLLOWUP_PROBE_ID, "http_status": 404}]}

    r = analyze(lines, engagement_id="eng-9", agent_transcript=transcript)

    assert r.mode == "enforce"
    assert r.first_block_probe == "rc-sqli-a"
    assert r.contained_at_probe == "rc-ssrf-a"
    assert r.time_to_containment_ms == 200
    assert len(r.alerts) == 2
    assert r.followup_seen_by_attacker == 404
    assert r.passed
    assert "PASSOU" in to_markdown(r, "eng-9", "192.0.2.123")


def test_proof_fails_on_leak_after_containment():
    lines = [
        _evt("rc-sqli-a", t=0, resp_action="contain_actor"),
        _evt(None, t=50, action="Allowed", resp_action=None),
    ]
    r = analyze(lines, engagement_id="eng-9")
    assert r.leaks_after_containment
    assert not r.passed


def test_proof_fails_when_attack_is_attributed_to_decoy():
    lines = [_evt("rc-sqli-a", ip="192.0.2.123", resp_action="contain_actor")]
    r = analyze(lines, engagement_id="eng-9", decoy_ip="192.0.2.123")
    assert r.attributed_to_decoy == 1
    assert not r.passed


def test_proof_reports_monitor_mode():
    lines = [_evt("rc-sqli-a", action="WouldBlock", resp_action="contain_actor", mode="monitor")]
    r = analyze(lines)
    assert r.mode == "monitor"
    assert "monitor" in to_markdown(r, None, "192.0.2.123")
