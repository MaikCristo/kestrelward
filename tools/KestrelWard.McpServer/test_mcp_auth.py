"""Testes da autenticação/autorização do KestrelWard MCP Server (Etapa 6)."""

import json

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
