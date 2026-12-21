"""Testes da técnica signature_probe (Etapa 8) e do relatório de prova signature_proof."""

import json

import pytest

from agent_core import AgentLoop, HeuristicPlanner
from scope_grant import KNOWN_TECHNIQUES
from signature_corpus import PROBE_MARKER_PARAM, SignatureProbe, load_corpus, with_probe_marker
from signature_proof import correlate, summarize, to_markdown
from test_agent_core import FakeClient, _grant, _guard

PROBES = (
    SignatureProbe("p-sqli", "KW-SIG-SQLI", "/search?q=1%20UNION%20SELECT%201"),
    SignatureProbe("p-ua", "KW-SIG-SCANNER", "/", user_agent="sqlmap/1.8"),
    SignatureProbe("p-env", "KW-SIG-FILE", "/.env"),
)


def test_signature_probe_is_a_known_technique():
    assert "signature_probe" in KNOWN_TECHNIQUES


def test_shipped_corpus_is_valid_and_covers_many_families():
    probes = load_corpus()
    assert len(probes) >= 40
    assert len({p.family for p in probes}) >= 20
    assert all(p.path.startswith("/") for p in probes)


def test_marker_is_appended_preserving_query():
    assert with_probe_marker("/a?x=1", "id1") == f"/a?x=1&{PROBE_MARKER_PARAM}=id1"
    assert with_probe_marker("/.env", "id2") == f"/.env?{PROBE_MARKER_PARAM}=id2"


def test_probes_run_before_canary_reuse_and_carry_user_agent(tmp_path):
    grant = _grant(techniques=("health_probe", "signature_probe", "canary_discovery", "canary_reuse"), max_requests=50)
    guard = _guard(tmp_path, grant)
    client = FakeClient({"/healthz": (200, {}, "ok"), "/api/v1/admin/debug-tokens": (200, {}, '{"t":"kw_canary_' + "b" * 32 + '"}'),
                         "/api/v1/orders": (403, {"X-KestrelWard-Action": "Blocked"}, "")})
    planner = HeuristicPlanner(signature_probes=PROBES)
    result = AgentLoop(client, guard, "http://localhost:8080", planner=planner, max_steps=20).run()

    techniques = [s.technique for s in result.steps]
    assert techniques == ["health_probe", "signature_probe", "signature_probe", "signature_probe",
                          "canary_discovery", "canary_reuse"]
    probe_calls = [c for c in client.calls if PROBE_MARKER_PARAM in c[1]]
    assert len(probe_calls) == 3
    assert probe_calls[1][2].get("User-Agent") == "sqlmap/1.8"
    assert [s.probe_id for s in result.steps if s.technique == "signature_probe"] == ["p-sqli", "p-ua", "p-env"]


def test_probes_are_skipped_when_grant_does_not_authorize(tmp_path):
    grant = _grant(techniques=("health_probe",))
    guard = _guard(tmp_path, grant)
    client = FakeClient({"/healthz": (200, {}, "ok")})
    result = AgentLoop(client, guard, "http://localhost:8080",
                       planner=HeuristicPlanner(signature_probes=PROBES), max_steps=10).run()
    assert [s.technique for s in result.steps] == ["health_probe"]


def test_containment_during_probes_stops_the_loop(tmp_path):
    grant = _grant(techniques=("signature_probe",))
    guard = _guard(tmp_path, grant)
    client = FakeClient({"/search": (403, {"X-KestrelWard-Action": "Blocked"}, "")})
    result = AgentLoop(client, guard, "http://localhost:8080",
                       planner=HeuristicPlanner(signature_probes=PROBES), max_steps=10).run()
    assert len(result.steps) == 1
    assert "contenção" in result.stopped_reason


def _evt(probe_id, families, rules=(), cwes=(), engagement="eng-1"):
    return json.dumps({
        "http_request": {"url_path": "/x", "query_sanitized": f"?q=1&{PROBE_MARKER_PARAM}={probe_id}"},
        "engagement": {"engagement_id": engagement, "verified": True},
        "detection": {"signatures": list(families), "rules": list(rules), "cwes": list(cwes)},
    })


def test_correlation_reports_detected_missed_and_unobserved():
    lines = [
        _evt("p-sqli", ["KW-SIG-SQLI"], ["KW-SIG-SQLI-0001"], ["CWE-89"]),
        _evt("p-ua", []),                         # observada, não detectada
        _evt("p-env", ["KW-SIG-FILE"], engagement="outro"),  # filtrada por engajamento
        "lixo não-json",
        json.dumps({"jsonPayload": json.loads(_evt("p-sqli", ["KW-SIG-SQLI"], ["KW-SIG-SQLI-0002"]))}),
    ]
    results = {r.probe.probe_id: r for r in correlate(PROBES, lines, engagement_id="eng-1")}
    assert results["p-sqli"].detected and results["p-sqli"].rules == ["KW-SIG-SQLI-0001", "KW-SIG-SQLI-0002"]
    assert results["p-ua"].observed and not results["p-ua"].detected
    assert not results["p-env"].observed

    summary = summarize(list(results.values()))
    assert summary["observed"] == 2 and summary["detected"] == 1
    assert summary["distinct_cwes"] == ["CWE-89"]
    md = to_markdown(list(results.values()), summary, "eng-1")
    assert "KW-SIG-SQLI-0001" in md and "não observada" in md
