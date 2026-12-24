"""Testes da Etapa 18: corpus Red de runtime e prova offline (cada mentira nos artefatos tem de reprovar)."""

import hashlib
import json

import pytest

from runtime_campaign import DEFAULT_CORPUS_PATH, load_corpus, write_sensor_streams
from runtime_proof import analyze, to_markdown

CORPUS = load_corpus()


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def _write_audit(path, entries):
    prev, lines = "0" * 64, []
    for entry in entries:
        line = json.dumps({**entry, "prev_hash": prev})
        prev = hashlib.sha256(line.encode("utf-8")).hexdigest()
        lines.append(line)
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")


def _good_artifacts():
    """Artefatos coerentes com o corpus, como o teste .NET os grava."""
    decisions, ocsf, audit = [], [], []
    for e in CORPUS.events:
        decisions.append({"event_id": e.event_id, "signal": e.expected_signal, "outcome": e.expected_outcome})
        if e.expected_signal:
            ocsf.append({"finding_info": {"rule_id": e.expected_signal}})
        if e.expected_outcome == "pending_approval":
            audit.append({"event": "case_opened", "details": {
                "instance_hint": e.event_id, "signals": e.expected_signal, "status": "PendingApproval"}})
        elif e.expected_outcome == "alert_only":
            audit.append({"event": "request_rejected", "reason": "below_min_severity"})
    return decisions, ocsf, audit


def _analyze(tmp_path, decisions, ocsf, audit):
    _write_jsonl(tmp_path / "decisions.jsonl", decisions)
    _write_jsonl(tmp_path / "ocsf.jsonl", ocsf)
    _write_audit(tmp_path / "audit.jsonl", audit)
    return analyze(CORPUS, tmp_path)


def test_corpus_covers_every_runtime_signal_and_both_sensors():
    assert {e.expected_signal for e in CORPUS.events if e.expected_signal} == {
        "KW-RUNTIME-PROCESS-SPAWN", "KW-RUNTIME-PRIVESC", "KW-RUNTIME-SENSITIVE-FILE",
        "KW-RUNTIME-EGRESS", "KW-RUNTIME-ANOMALY"}
    assert {e.sensor for e in CORPUS.events} == {"falco", "tetragon"}
    assert any(e.expected_outcome == "filtered" for e in CORPUS.events)


def test_privacy_canaries_are_really_planted_in_events():
    blob = json.dumps([e.event for e in CORPUS.events])
    assert CORPUS.privacy_canaries and all(c in blob for c in CORPUS.privacy_canaries)


@pytest.mark.parametrize("change", [
    {"sensor": "outro"}, {"expected_outcome": "isolated"}, {"expected_signal": None}, {"id": "rt-falco-escape"},
])
def test_malformed_corpus_is_rejected(tmp_path, change):
    data = json.loads(DEFAULT_CORPUS_PATH.read_text(encoding="utf-8"))
    data["events"][0].update(change)
    path = tmp_path / "corpus.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError):
        load_corpus(path)


def test_streams_hold_raw_sensor_events(tmp_path):
    paths = write_sensor_streams(CORPUS, tmp_path)
    lines = [json.loads(x) for p in paths.values() for x in p.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == len(CORPUS.events)
    assert not any("expected_outcome" in x for x in lines)


def test_proof_passes_with_coherent_artifacts(tmp_path):
    report = _analyze(tmp_path, *_good_artifacts())
    assert report.passed
    assert "PASSOU" in to_markdown(report)


def test_proof_fails_without_artifacts(tmp_path):
    assert not analyze(CORPUS, tmp_path).passed


def test_proof_fails_when_audit_does_not_confirm_the_case(tmp_path):
    decisions, ocsf, audit = _good_artifacts()
    audit = [e for e in audit if (e.get("details") or {}).get("instance_hint") != "rt-falco-shell"]
    report = _analyze(tmp_path, decisions, ocsf, audit)
    assert [e.event_id for e in report.events if not e.passed] == ["rt-falco-shell"]


def test_proof_fails_when_something_was_executed(tmp_path):
    decisions, ocsf, audit = _good_artifacts()
    report = _analyze(tmp_path, decisions, ocsf, audit + [{"event": "isolated", "actor": "automatic"}])
    assert report.executions == 1 and not report.passed


def test_proof_fails_when_rejection_reason_changes(tmp_path):
    decisions, ocsf, audit = _good_artifacts()
    for entry in audit:
        if entry["event"] == "request_rejected":
            entry["reason"] = "signal_not_allowed"  # o defeito que este cenário descobriu na 18a
    assert not _analyze(tmp_path, decisions, ocsf, audit).passed


def test_proof_fails_when_an_alert_is_missing(tmp_path):
    decisions, ocsf, audit = _good_artifacts()
    assert not _analyze(tmp_path, decisions, ocsf[1:], audit).passed


def test_proof_fails_on_tampered_audit(tmp_path):
    assert _analyze(tmp_path, *_good_artifacts()).passed
    path = tmp_path / "audit.jsonl"
    path.write_text(path.read_text(encoding="utf-8").replace("PendingApproval", "PendingApprovaL", 1), encoding="utf-8")
    assert not analyze(CORPUS, tmp_path).audit_valid


def test_proof_fails_on_leaked_canary(tmp_path):
    decisions, ocsf, audit = _good_artifacts()
    ocsf[0]["path"] = CORPUS.privacy_canaries[0]
    report = _analyze(tmp_path, decisions, ocsf, audit)
    assert report.leaks and not report.passed
