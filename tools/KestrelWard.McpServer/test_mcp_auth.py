"""Testes da autenticação/autorização do KestrelWard MCP Server (Etapa 6)."""

import json
from pathlib import Path

import pytest

import auth
import server
from auth import READ, WRITE, McpAuthenticator

OP = "operator-secret-token"
RO = "readonly-secret-token"


def _use(authenticator: McpAuthenticator):
    auth.set_authenticator(authenticator)


@pytest.fixture(autouse=True)
def _reset_authenticator():
    yield
    auth.set_authenticator(McpAuthenticator())  # estado limpo entre testes


# ---------------------------------------------------------------- autenticador

def test_operator_token_has_read_and_write():
    a = McpAuthenticator(operator_token=OP)
    assert a.authorize(OP, READ).granted is True
    assert a.authorize(OP, WRITE).granted is True
    assert a.mode == "token"


def test_readonly_token_is_read_only():
    a = McpAuthenticator(readonly_token=RO)
    assert a.authorize(RO, READ).granted is True
    w = a.authorize(RO, WRITE)
    assert w.granted is False
    assert w.principal == "readonly"


def test_wrong_token_is_denied():
    a = McpAuthenticator(operator_token=OP)
    r = a.authorize("token-errado", READ)
    assert r.granted is False
    assert r.principal == "anonymous"


def test_failclosed_when_nothing_configured():
    a = McpAuthenticator()  # sem tokens, sem insecure
    assert a.mode == "locked"
    assert a.authorize("qualquer", READ).granted is False
    assert a.authorize("", READ).granted is False


def test_insecure_mode_grants_but_flags():
    a = McpAuthenticator(allow_insecure=True)
    assert a.mode == "insecure"
    r = a.authorize("", WRITE)
    assert r.granted is True
    assert r.principal == "insecure"


def test_configured_token_overrides_insecure_flag():
    # Com token configurado, o modo inseguro é ignorado (token exigido mesmo assim).
    a = McpAuthenticator(operator_token=OP, allow_insecure=True)
    assert a.mode == "token"
    assert a.authorize("", READ).granted is False
    assert a.authorize(OP, READ).granted is True


def test_fingerprint_is_not_raw_token():
    fp = auth.fingerprint(OP)
    assert fp != OP
    assert len(fp) == 12
    assert auth.fingerprint("") == "-"


# ---------------------------------------------------------------- ferramentas

def test_tool_denies_and_does_not_read_data_without_token(tmp_path):
    log = tmp_path / "ocsf.jsonl"
    log.write_text(json.dumps({"severity_id": 5, "action": "Blocked"}) + "\n", encoding="utf-8")
    _use(McpAuthenticator(operator_token=OP))

    res = server.get_recent_ocsf_events(log_file=str(log), auth_token="errado")
    assert res["status"] == "unauthorized"
    assert "events" not in res  # não leu/retornou dados


def test_tool_allows_with_operator_token(tmp_path):
    log = tmp_path / "ocsf.jsonl"
    log.write_text(json.dumps({"severity_id": 5, "action": "Blocked"}) + "\n", encoding="utf-8")
    _use(McpAuthenticator(operator_token=OP))

    res = server.get_recent_ocsf_events(log_file=str(log), auth_token=OP)
    assert "events" in res
    assert res["total_matched"] == 1


def test_create_jira_requires_write_scope():
    _use(McpAuthenticator(readonly_token=RO))

    denied = server.create_jira_security_ticket("s", "d", auth_token=RO)
    assert denied["status"] == "unauthorized"
    assert "payload" not in denied  # efeito/preparação não ocorreu


def test_create_jira_dry_run_with_operator():
    _use(McpAuthenticator(operator_token=OP))
    res = server.create_jira_security_ticket("s", "d", dry_run=True, auth_token=OP)
    assert res["status"] == "dry_run"
    assert "payload" in res


def test_audit_never_leaks_raw_token(capsys):
    _use(McpAuthenticator(operator_token=OP))
    server.get_recent_ocsf_events(auth_token=OP, log_file="/nao/existe")
    err = capsys.readouterr().err
    assert OP not in err                       # token em claro NUNCA aparece
    assert auth.fingerprint(OP) in err         # apenas o fingerprint
    # a linha de auditoria é JSON válido
    last = [l for l in err.strip().splitlines() if "kestrelward-mcp-auth" in l][-1]
    assert json.loads(last)["granted"] is True


# ---------------------------------------------------------------- Etapa 9: alertas de alta fidelidade

def _write(tmp_path, events):
    log = tmp_path / "ocsf.jsonl"
    log.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    return str(log)


_TRAFFIC_BLOCK = {"class_uid": 4002, "severity_id": 4, "action": "Blocked", "src_endpoint": {"ip": "203.0.113.9"},
                  "response": {"mode": "enforce", "action": "contain_actor", "enforced": True}}
_ALERT = {**_TRAFFIC_BLOCK, "class_uid": 2004, "severity_id": 5,
          "finding_info": {"rule_id": "KW-RESPONSE-ACTOR-CONTAINED", "title": "Ator contido"}}
_CANARY_REUSE = {"class_uid": 4002, "severity_id": 5, "action": "Blocked", "src_endpoint": {"ip": "198.51.100.1"},
                 "finding_info": {"rule_id": "KW-CANARY-001", "canary_token_id": "KW-KEY-1"}}


def test_alerts_tool_lists_only_detection_findings(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    res = server.list_high_fidelity_alerts(log_file=_write(tmp_path, [_TRAFFIC_BLOCK, _ALERT, _CANARY_REUSE]), auth_token=OP)
    assert res["total_alerts"] == 1
    assert res["alerts"][0]["rule_id"] == "KW-RESPONSE-ACTOR-CONTAINED"
    assert res["alerts"][0]["response"]["action"] == "contain_actor"


def test_canary_breaches_exclude_response_blocks_and_alerts(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    res = server.list_canary_breaches(log_file=_write(tmp_path, [_TRAFFIC_BLOCK, _ALERT, _CANARY_REUSE]), auth_token=OP)
    assert res["total_breaches"] == 1
    assert res["breaches"][0]["rule_id"] == "KW-CANARY-001"


def test_summary_does_not_double_count_alerts(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    res = server.summarize_attack_telemetry(log_file=_write(tmp_path, [_TRAFFIC_BLOCK, _ALERT, _CANARY_REUSE]), auth_token=OP)
    assert res["total_events"] == 2
    assert res["high_fidelity_alerts"] == 1
    assert res["response_actions"] == {"contain_actor": 1}


def test_alerts_tool_requires_read_scope(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    res = server.list_high_fidelity_alerts(log_file=_write(tmp_path, [_ALERT]), auth_token="errado")
    assert res["status"] == "unauthorized"


# ---------------------------------------------------------------- Etapa 10: abuso de autenticação/API

_LOGIN_FAIL = {"class_uid": 4002, "severity_id": 4, "action": "Allowed", "src_endpoint": {"ip": "203.0.113.20"},
               "http_request": {"url_path": "/api/auth/login"},
               "auth_abuse": {"signals": ["KW-AUTH-BRUTEFORCE"], "cwes": ["CWE-307"],
                              "login_outcome": "failure", "account_ref": "a1b2c3d4e5f6"}}
_JWT_NONE = {"class_uid": 4002, "severity_id": 5, "action": "Blocked", "src_endpoint": {"ip": "203.0.113.21"},
             "http_request": {"url_path": "/api/me"},
             "auth_abuse": {"signals": ["KW-AUTH-JWT-NONE"], "cwes": ["CWE-347"], "jwt_alg": "none"},
             "response": {"action": "block_request", "enforced": True}}
_AUTH_ALERT = {**_JWT_NONE, "class_uid": 2004}


def test_auth_abuse_tool_counts_and_filters(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    log = _write(tmp_path, [_LOGIN_FAIL, _JWT_NONE, _AUTH_ALERT, _CANARY_REUSE])
    res = server.list_auth_abuse_events(log_file=log, auth_token=OP)
    assert res["total_events"] == 2, "alertas 2004 e eventos sem auth_abuse ficam de fora"
    assert res["by_signal"] == {"KW-AUTH-BRUTEFORCE": 1, "KW-AUTH-JWT-NONE": 1}
    assert res["login_failures"] == 1
    only = server.list_auth_abuse_events(log_file=log, signal="kw-auth-jwt-none", auth_token=OP)
    assert only["total_events"] == 1 and only["events"][0]["jwt_alg"] == "none"


def test_auth_abuse_tool_requires_read_scope(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    assert server.list_auth_abuse_events(log_file=_write(tmp_path, [_LOGIN_FAIL]), auth_token="x")["status"] == "unauthorized"


def test_summary_counts_auth_signals(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    res = server.summarize_attack_telemetry(log_file=_write(tmp_path, [_LOGIN_FAIL, _JWT_NONE, _AUTH_ALERT]), auth_token=OP)
    assert res["auth_abuse_signals"] == {"KW-AUTH-BRUTEFORCE": 1, "KW-AUTH-JWT-NONE": 1}


def test_recommendation_covers_auth_subtechniques():
    _use(McpAuthenticator(operator_token=OP))
    assert "MFA" in server.recommend_defensive_rule("T1110.004", auth_token=OP)["action"]
    assert "none" in server.recommend_defensive_rule("T1606", auth_token=OP)["action"]


# ---------------- Etapa 11: evidência de workload e auditoria do Responder ----------------

_WL_ALERT = {"class_uid": 2004, "severity_id": 5, "action": "Alerted", "src_endpoint": {"ip": "198.51.100.70"},
             "http_request": {"url_path": "/uploads/x.php"},
             "finding_info": {"rule_id": "KW-WORKLOAD-WEBSHELL", "title": "web shell", "mitre_attack_id": "T1505.003"},
             "workload": {"signals": ["KW-WORKLOAD-WEBSHELL"], "target_kind": "self", "containment_requested": True,
                          "request_id": "r1"}}
_WL_TRAFFIC = {**_WL_ALERT, "class_uid": 4002}


def test_workload_tool_lists_only_workload_alerts(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    res = server.list_workload_evidence(log_file=_write(tmp_path, [_WL_ALERT, _WL_TRAFFIC, _AUTH_ALERT]), auth_token=OP)
    assert res["total_alerts"] == 1, "tráfego 4002 e alertas de outras regras ficam de fora"
    assert res["by_signal"] == {"KW-WORKLOAD-WEBSHELL": 1}
    assert res["containment_requested"] == 1
    assert res["alerts"][0]["workload"]["request_id"] == "r1"


def _audit(tmp_path, entries):
    import hashlib as _h

    prev, lines = "0" * 64, []
    for e in entries:
        line = json.dumps({**e, "prev_hash": prev}, separators=(",", ":"))
        lines.append(line)
        prev = _h.sha256(line.encode()).hexdigest()
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_containment_audit_summary_and_tamper_detection(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    path = _audit(tmp_path, [
        {"seq": 1, "event": "case_opened", "actor": "lab-app", "case_id": "c1", "ts": "t1"},
        {"seq": 2, "event": "request_rejected", "actor": "127.0.0.1", "reason": "replay"},
        {"seq": 3, "event": "approver_denied", "actor": "127.0.0.1", "reason": "invalid_token"},
        {"seq": 4, "event": "isolated", "actor": "alice", "case_id": "c1", "details": {"target": "svc/revisions/r2"}},
        {"seq": 5, "event": "released", "actor": "system", "case_id": "c1", "reason": "ttl"},
    ])
    res = server.summarize_containment_audit(str(path), auth_token=OP)
    assert res["chain_valid"] is True and res["lines"] == 5
    assert res["rejection_reasons"] == {"replay": 1} and res["approver_denied"] == 1
    assert res["cases"] == [{"case_id": "c1", "opened_at": "t1", "state": "released", "last_actor": "system",
                             "reason": "ttl", "target": "svc/revisions/r2"}]

    path.write_text(path.read_text(encoding="utf-8").replace('"alice"', '"mallory"'), encoding="utf-8")
    tampered = server.summarize_containment_audit(str(path), auth_token=OP)
    assert tampered["chain_valid"] is False and tampered["first_broken_line"] == 5


def test_workload_tools_require_read_scope(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    assert server.list_workload_evidence(log_file=_write(tmp_path, [_WL_ALERT]), auth_token="x")["status"] == "unauthorized"
    assert server.summarize_containment_audit(str(tmp_path / "a.jsonl"), auth_token="x")["status"] == "unauthorized"
    assert server.summarize_containment_audit(str(tmp_path / "missing.jsonl"), auth_token=OP)["status"] == "not_found"


def test_recommendation_covers_workload_techniques():
    _use(McpAuthenticator(operator_token=OP))
    assert "Responder" in server.recommend_defensive_rule("T1505.003", auth_token=OP)["action"]
    assert "egress" in server.recommend_defensive_rule("T1552.005", auth_token=OP)["action"]
    assert "movimento lateral" in server.recommend_defensive_rule("T1552", auth_token=OP)["action"]


# ---------------- Etapa 12: flood na camada 7 ----------------

_L7_EVENT = {"class_uid": 4002, "severity_id": 4, "action": "Blocked", "src_endpoint": {"ip": "198.51.100.10"},
             "http_request": {"url_path": "/produtos"},
             "response": {"action": "contained"},
             "l7_flood": {"signals": ["KW-L7-BURST"], "actor_requests_in_window": 60, "route": None}}
_L7_ROUTE = {"class_uid": 2004, "severity_id": 4, "action": "Allowed", "src_endpoint": {"ip": "198.51.100.11"},
             "http_request": {"url_path": "/api/reports/x"},
             "finding_info": {"rule_id": "KW-RESPONSE-L7-DISTRIBUTED"},
             "l7_flood": {"signals": ["KW-L7-DISTRIBUTED"], "actor_requests_in_window": 1, "route": "/api/reports"}}


def test_l7_flood_tool_counts_signals_routes_and_containment(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    res = server.list_l7_flood_events(log_file=_write(tmp_path, [_L7_EVENT, _L7_ROUTE, _AUTH_ALERT]), auth_token=OP)
    assert res["total_events"] == 2, "eventos sem bloco l7_flood ficam de fora"
    assert res["by_signal"] == {"KW-L7-BURST": 1, "KW-L7-DISTRIBUTED": 1}
    assert res["contained_actor_events"] == 1
    assert res["top_expensive_routes"] == [("/api/reports", 1)]
    only = server.list_l7_flood_events(log_file=_write(tmp_path, [_L7_EVENT, _L7_ROUTE]), signal="kw-l7-burst", auth_token=OP)
    assert only["total_events"] == 1 and only["events"][0]["signals"] == ["KW-L7-BURST"]


def test_l7_flood_tool_requires_read_scope(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    assert server.list_l7_flood_events(log_file=_write(tmp_path, [_L7_EVENT]), auth_token="x")["status"] == "unauthorized"


def test_rate_limit_recommendation_is_multicloud():
    _use(McpAuthenticator(operator_token=OP))
    platforms = server.recommend_rate_limit_rule("", auth_token=OP)["platforms"]
    assert {"cloudarmor", "aws-waf", "azure-frontdoor", "cloudflare", "nginx"} <= set(platforms)
    gcp = server.recommend_rate_limit_rule("cloudarmor", auth_token=OP)
    assert "rate-based-ban" in gcp["recommendation"] and "volumétrico" in gcp["honest_note"]
    aws = server.recommend_rate_limit_rule("AWS-WAF", auth_token=OP)
    assert "RateBasedStatement" in aws["recommendation"]
    assert server.recommend_rate_limit_rule("x", auth_token="y")["status"] == "unauthorized"


def _make_proposals(tmp_path):
    """Gera um diretório de propostas real rodando o job de threat-intel contra as fixtures."""
    import sys
    ti = str((Path(__file__).resolve().parents[1] / "KestrelWard.ThreatIntel"))
    sys.path.insert(0, ti)
    try:
        import intel_job
        intel_job.run(None, live=False, store_path=str(tmp_path / "intel.jsonl"),
                      proposals_dir=str(tmp_path / "proposals"))
    finally:
        sys.path.remove(ti)
    return str(tmp_path / "proposals")


def test_intel_proposals_tool_lists_inert_proposals(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    res = server.list_intel_proposals(proposals_dir=_make_proposals(tmp_path), auth_token=OP)
    assert res["counts"]["signatures"] == 1
    sig = res["signature_proposals"][0]
    assert sig["status"] == "proposed" and sig["inert_until_approved"] is True
    assert "/panel/gate.php" in sig["phrases"]
    assert res["reputation_proposals"][0]["indicator_count"] == 4
    assert any("NUNCA auto-aplicar" in c for c in res["review_checklist"])
    assert "se aplica sozinho" in res["honest_note"]


def test_intel_proposals_tool_requires_read_scope(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    assert server.list_intel_proposals(proposals_dir=str(tmp_path), auth_token="x")["status"] == "unauthorized"


def test_intel_proposals_tool_handles_missing_dir():
    _use(McpAuthenticator(operator_token=OP))
    res = server.list_intel_proposals(proposals_dir="C:/no/such/dir/xyz", auth_token=OP)
    assert res["status"] == "empty"


def test_model_versions_tool_lists_lineage(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    reg = tmp_path / "registry.json"
    reg.write_text(json.dumps({"versions": [
        {"version": 1, "status": "production", "trained_at": "2026-12-23T00:00:00Z",
         "sample_counts": {"real": 240}, "metrics": {"separation_gap": 0.25},
         "drift": {"overall_level": "baseline", "max_psi": 0.0}, "data_fingerprint": "abc123",
         "promoted_at": "2026-12-23T01:00:00Z"},
        {"version": 2, "status": "candidate", "trained_at": "2026-12-23T02:00:00Z",
         "sample_counts": {"real": 240}, "metrics": {"separation_gap": 0.26},
         "drift": {"overall_level": "moderate", "max_psi": 0.18}, "data_fingerprint": "def456"},
    ]}), encoding="utf-8")
    res = server.list_model_versions(registry_file=str(reg), auth_token=OP)
    assert res["total_versions"] == 2
    assert res["production_version"] == 1
    assert res["candidates_awaiting_approval"] == [2]
    assert res["versions"][1]["drift_level"] == "moderate"
    assert "não muda sozinha" in res["honest_note"]


def test_model_versions_tool_requires_read_scope(tmp_path):
    _use(McpAuthenticator(operator_token=OP))
    assert server.list_model_versions(registry_file=str(tmp_path / "x.json"), auth_token="nope")["status"] == "unauthorized"
