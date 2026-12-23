"""Testes do SOC (Etapa 16). Rodar deste diretório: python -m pytest -q. Stdlib-only, sem rede."""
from __future__ import annotations

import json

import pytest

import siem_export
from correlate import (correlate, correlation_findings, classify_stage, load_events,
                       STAGE_RECON, STAGE_ATTEMPT, STAGE_CANARY, STAGE_REUSE, STAGE_CONTAINMENT)
from dashboard import render
from siem_export import make_connector, ElasticBulkConnector, LokiConnector


def _evt(ip, t, rule_id=None, action="Allowed", severity=1, canary_token=None, canary_triggered=0,
         class_uid=4002, path="/", mitre=""):
    e = {"time": t, "class_uid": class_uid, "action": action, "severity_id": severity,
         "src_endpoint": {"ip": ip}, "http_request": {"url_path": path},
         "finding_info": {"rule_id": rule_id, "mitre_attack": mitre}}
    if canary_token:
        e["finding_info"]["canary_token_id"] = canary_token
    if canary_triggered:
        e["ml_features"] = {"is_canary_triggered": 1}
    return e


# ------------------------------- classificação de estágio -------------------------------

def test_classify_stages():
    assert classify_stage(_evt("1.1.1.1", 1, "KW-SIG-SCANNER-0001")) == STAGE_RECON
    assert classify_stage(_evt("1.1.1.1", 2, "KW-SIG-SQLI-0001")) == STAGE_ATTEMPT
    assert classify_stage(_evt("1.1.1.1", 3, "KW-L7-BURST")) == STAGE_ATTEMPT
    assert classify_stage(_evt("1.1.1.1", 4, canary_triggered=1)) == STAGE_CANARY
    assert classify_stage(_evt("1.1.1.1", 5, "KW-CANARY", action="Blocked", severity=5,
                               canary_token="kw_canary_x")) == STAGE_REUSE
    assert classify_stage(_evt("1.1.1.1", 6, "KW-RESPONSE-ACTOR-CONTAINED", class_uid=2004)) == STAGE_CONTAINMENT
    assert classify_stage(_evt("1.1.1.1", 7, "KW-UNRELATED")) is None


# ------------------------------- correlação -------------------------------

def _full_chain_events(ip="203.0.113.9"):
    return [
        _evt(ip, 1000, "KW-SIG-SCANNER-0001", path="/admin", mitre="T1595"),
        _evt(ip, 2000, "KW-SIG-SQLI-0007", severity=4, path="/search", mitre="T1190"),
        _evt(ip, 3000, canary_triggered=1, path="/.env"),
        _evt(ip, 4000, "KW-CANARY-REUSE", action="Blocked", severity=5, canary_token="kw_canary_1"),
        _evt(ip, 5000, "KW-RESPONSE-ACTOR-CONTAINED", class_uid=2004, severity=5),
    ]


def test_correlate_reconstructs_full_kill_chain():
    cases = correlate(_full_chain_events())
    assert len(cases) == 1
    c = cases[0]
    assert c.stages == [STAGE_RECON, STAGE_ATTEMPT, STAGE_CANARY, STAGE_REUSE, STAGE_CONTAINMENT]
    assert c.depth == 5 and c.contained is True and c.significant is True
    assert "T1190" in c.techniques and c.max_severity == 5


def test_correlate_orders_timeline_and_separates_actors():
    evts = _full_chain_events("203.0.113.9") + [_evt("198.51.100.5", 1500, "KW-SIG-XSS-0001")]
    cases = correlate(evts)
    assert len(cases) == 2
    # Caso significativo (cadeia completa) vem primeiro.
    assert cases[0].actor == "203.0.113.9" and cases[0].significant
    minor = next(c for c in cases if c.actor == "198.51.100.5")
    assert minor.significant is False and minor.stages == [STAGE_ATTEMPT]


def test_single_attempt_is_not_significant():
    cases = correlate([_evt("9.9.9.9", 1, "KW-SIG-SQLI-0001", severity=4)])
    assert cases[0].significant is False  # uma tentativa isolada não é kill-chain


def test_reuse_alone_is_significant():
    cases = correlate([_evt("9.9.9.9", 1, "KW-CANARY", action="Blocked", severity=5, canary_token="kw_canary_z")])
    assert cases[0].significant is True  # reuso = malícia confirmada


def test_correlation_findings_only_significant():
    cases = correlate(_full_chain_events() + [_evt("1.2.3.4", 1, "KW-SIG-XSS-0001")])
    findings = correlation_findings(cases)
    assert len(findings) == 1
    f = findings[0]
    assert f["rule_id"] == "KW-CORR-KILLCHAIN" and f["actor"] == "203.0.113.9"
    assert "CONFIRMADA" in f["summary"] and f["contained"] is True


def test_load_events_skips_bad_lines(tmp_path):
    p = tmp_path / "o.jsonl"
    p.write_text(json.dumps(_evt("1.1.1.1", 1, "KW-SIG-SQLI-0001")) + "\n{bad json\n", encoding="utf-8")
    assert len(load_events(p)) == 1


# ------------------------------- dashboard -------------------------------

def test_dashboard_is_self_contained_and_escaped():
    # dado do atacante (aqui no campo da técnica, renderizado na tabela) deve sair escapado; nenhum recurso externo.
    evts = _full_chain_events()
    evts.append(_evt("203.0.113.9", 2500, "KW-SIG-XSS-0001", severity=4, mitre="<script>alert(1)</script>"))
    html = render(evts, correlate(evts))
    assert "<!DOCTYPE html>" in html
    assert "http://" not in html and "https://" not in html  # sem CDN/links externos
    assert "<script>alert(1)</script>" not in html            # dado do atacante foi escapado
    assert "&lt;script&gt;" in html
    assert "203.0.113.9" in html and "Kill-chain" in html


def test_dashboard_handles_empty():
    html = render([], [])
    assert "<!DOCTYPE html>" in html and "Sem eventos" in html


# ------------------------------- conectores SIEM -------------------------------

def _events():
    return [_evt("203.0.113.9", 1000, "KW-SIG-SQLI-0007", severity=4, mitre="T1190", class_uid=2004, action="Blocked"),
            _evt("198.51.100.5", 2000, "KW-L7-BURST", severity=3)]


def test_splunk_format_is_ndjson_with_event_wrapper():
    out = make_connector("splunk").format(_events())
    lines = [json.loads(l) for l in out.splitlines()]
    assert len(lines) == 2
    assert lines[0]["sourcetype"] == "kestrelward:ocsf" and "event" in lines[0] and "time" in lines[0]


def test_elastic_bulk_has_action_and_doc_lines():
    out = ElasticBulkConnector().format(_events())
    lines = out.strip().split("\n")
    assert len(lines) == 4  # 2 pares (ação + doc)
    assert json.loads(lines[0])["index"]["_index"] == "kestrelward-ocsf"
    doc = json.loads(lines[1])
    assert doc["rule"]["id"] == "KW-SIG-SQLI-0007" and doc["threat"]["technique"]["id"] == "T1190"
    assert doc["kestrelward"]["class_uid"] == 2004


def test_loki_streams_sorted_by_timestamp():
    out = json.loads(LokiConnector().format(_events()))
    values = out["streams"][0]["values"]
    assert len(values) == 2 and values[0][0] <= values[1][0]
    assert out["streams"][0]["stream"]["app"] == "kestrelward"


def test_chronicle_wraps_entries():
    out = json.loads(make_connector("chronicle").format(_events()))
    assert out["log_type"] == "KESTRELWARD_OCSF" and len(out["entries"]) == 2


def test_unknown_connector_raises():
    with pytest.raises(ValueError):
        make_connector("datadog")


def test_push_refuses_without_env(monkeypatch):
    for v in ("SPLUNK_HEC_URL", "SPLUNK_HEC_TOKEN"):
        monkeypatch.delenv(v, raising=False)
    res = make_connector("splunk").push(_events())
    assert res["status"] == "skipped" and "SPLUNK_HEC_URL" in res["reason"]


def test_all_four_connectors_registered():
    assert set(siem_export.CONNECTORS) == {"splunk", "elastic", "loki", "chronicle"}
