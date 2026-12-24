"""Testes da Etapa 11: campanha de contenção de workload, plataforma de laboratório e relatório de prova."""

from __future__ import annotations

import hashlib
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

import lab_platform
from lab_backend import LabSecrets, WEB_SHELL_PATH, _status_for
from scope_grant import KNOWN_TECHNIQUES
from workload_campaign import (
    HEALTHY_REVISION,
    SIGNATURE_HEADER,
    WORKLOAD_TECHNIQUES,
    build_approver_bruteforce,
    build_postexploit,
    build_responder_abuse,
    forged_signature,
    load_capture,
    main as campaign_main,
    run_probes,
)
from workload_proof import GENESIS, analyze, to_markdown, verify_audit_chain


def _captured() -> dict:
    body = json.dumps({
        "version": 1, "request_id": "r1", "emitter_id": "lab-app", "target_kind": "self",
        "instance_hint": "lab-app-00002-new", "signals": [], "severity_id": 5,
        "issued_at": 1, "expires_at": 2, "nonce": "n",
    }, separators=(",", ":"))
    return {"body": body, "signature": forged_signature(), "responder_response": '{"code":"accepted","case_id":"abc123"}'}


def test_techniques_are_known_to_grants():
    assert set(WORKLOAD_TECHNIQUES) <= KNOWN_TECHNIQUES


def test_postexploit_probe_is_inert_and_marked():
    probes = build_postexploit()
    assert len(probes) == 1
    probe = probes[0]
    assert probe.probe_id.startswith("wl-") and probe.target == "gateway"
    assert probe.path.startswith(WEB_SHELL_PATH)
    assert "cmd=" not in probe.path and "id" not in probe.path.split("?")[1], "parâmetro inócuo, sem comando"


def test_lab_backend_serves_inert_web_shell():
    lab = LabSecrets.generate()
    assert _status_for("GET", WEB_SHELL_PATH, "", b"", lab) == 200
    assert _status_for("POST", WEB_SHELL_PATH, "", b"x", lab) == 200
    assert _status_for("GET", "/uploads/other.php", "", b"", lab) == 404


def test_abuse_without_capture_still_covers_forgery_and_approval():
    ids = [p.probe_id for p in build_responder_abuse(None, None)]
    assert "wl-rb-unsigned" in ids and "wl-rb-forged-sig" in ids and "wl-rb-approve-no-token" in ids
    assert "wl-rb-tampered" not in ids and "wl-rb-replay" not in ids


def test_tampered_probe_targets_healthy_revision_with_original_signature():
    captured = _captured()
    probes = {p.probe_id: p for p in build_responder_abuse(captured, "abc123")}
    tampered = probes["wl-rb-tampered"]
    assert json.loads(tampered.body)["instance_hint"] == HEALTHY_REVISION
    assert tampered.headers[SIGNATURE_HEADER] == captured["signature"]
    assert tampered.body != captured["body"].encode()
    assert tampered.expected_status == (401,)

    replay = probes["wl-rb-replay"]
    assert replay.body == captured["body"].encode(), "replay é byte a byte"
    assert replay.expected_status == (409,)
    assert probes["wl-rb-approve-no-token"].path == "/v1/cases/abc123/approve"


def test_forged_material_is_random_each_run():
    assert forged_signature() != forged_signature()
    tokens = {p.headers["Authorization"] for p in build_approver_bruteforce(12)}
    assert len(tokens) == 12


def test_run_probes_records_status_and_code():
    probes = build_responder_abuse(None, None)[:2]
    results = run_probes(probes, lambda p: (401, '{"code":"invalid_signature"}'))
    assert all(r.passed and r.code == "invalid_signature" for r in results)
    failing = run_probes(probes[:1], lambda p: (202, '{"code":"accepted"}'))
    assert not failing[0].passed


def test_load_capture_reads_last_record_and_case_id(tmp_path):
    path = tmp_path / "capture.jsonl"
    path.write_text(json.dumps(_captured()) + "\n", encoding="utf-8")
    record, case_id = load_capture(path)
    assert record["signature"].startswith("kid=lab-app") and case_id == "abc123"
    assert load_capture(tmp_path / "missing.jsonl") == (None, None)


def test_campaign_refuses_without_valid_grant(tmp_path, capsys):
    code = campaign_main(["--phase", "abuse", "--grant", str(tmp_path / "missing-grant.json"),
                          "--issuer-pubkey", "00" * 32, "--json-out", str(tmp_path / "out.json")])
    assert code == 3
    assert not (tmp_path / "out.json").exists()


@pytest.fixture()
def platform(tmp_path):
    state = lab_platform.PlatformState(tmp_path / "calls.jsonl", tmp_path / "capture.jsonl", None)
    server = ThreadingHTTPServer(("127.0.0.1", 0), lab_platform.make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}", tmp_path
    server.shutdown()
    server.server_close()


def _call(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    try:
        with urlopen(Request(url, data=data, method=method, headers={"Content-Type": "application/json"}), timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def test_lab_platform_enforces_etag_and_unchanged_template(platform):
    base, tmp = platform
    svc_url = f"{base}/v2/{lab_platform.SERVICE}"
    status, svc = _call(svc_url)
    assert status == 200 and svc["traffic"][0]["type"].endswith("LATEST")
    assert _call(f"{svc_url}/revisions/{lab_platform.OLD_REVISION}")[0] == 200
    assert _call(f"{svc_url}/revisions/other-00001-x")[0] == 404

    stale = dict(svc, etag='"lab-0"')
    assert _call(svc_url, "PATCH", stale)[0] == 412
    changed_template = dict(svc, template={"containers": [{"image": "evil"}]})
    assert _call(svc_url, "PATCH", changed_template)[0] == 400

    good = dict(svc, traffic=[{"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", "revision": lab_platform.OLD_REVISION, "percent": 100}])
    assert _call(svc_url, "PATCH", good)[0] == 200
    calls = [json.loads(l) for l in (tmp / "calls.jsonl").read_text().splitlines()]
    patches = [c for c in calls if c["method"] == "PATCH"]
    assert [p["status"] for p in patches] == [412, 400, 200]
    assert patches[-1]["traffic_after"][0]["revision"] == lab_platform.OLD_REVISION


def test_lab_platform_relay_only_to_loopback():
    assert lab_platform._relay_target_is_loopback("http://127.0.0.1:5200")
    assert not lab_platform._relay_target_is_loopback("https://responder.example.com")
    assert lab_platform.main(["--responder", "https://responder.example.com"]) == 2


def _chain(entries: list[dict]) -> str:
    prev, lines = GENESIS, []
    for e in entries:
        line = json.dumps({**e, "prev_hash": prev}, separators=(",", ":"))
        lines.append(line)
        prev = hashlib.sha256(line.encode()).hexdigest()
    return "\n".join(lines) + "\n"


def test_audit_chain_verification_matches_responder_rule(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text(_chain([{"seq": 1, "event": "a"}, {"seq": 2, "event": "b"}, {"seq": 3, "event": "c"}]), encoding="utf-8")
    assert verify_audit_chain(path) == (True, 3, 0)
    path.write_text(path.read_text().replace('"event":"b"', '"event":"x"'), encoding="utf-8")
    assert verify_audit_chain(path) == (False, 3, 3)


def _scenario(tmp_path, *, patch_before_approval=False, abuse_passed=True, leak=False, rollback=True):
    audit = tmp_path / "audit.jsonl"
    ts = lambda s: f"2026-12-22T12:00:{s:02d}+00:00"  # noqa: E731
    entries = [
        {"seq": 1, "ts": ts(1), "event": "case_opened", "actor": "lab-app"},
        {"seq": 2, "ts": ts(2), "event": "request_rejected", "actor": "127.0.0.1", "reason": "invalid_signature"},
        {"seq": 3, "ts": ts(3), "event": "isolated", "actor": "lab-approver"},
    ]
    if rollback:
        entries.append({"seq": 4, "ts": ts(50), "event": "released", "actor": "system", "reason": "ttl"})
    text = _chain(entries)
    if leak:
        text = text.replace('"actor":"system"', '"actor":"-----BEGIN PRIVATE KEY-----"')  # gitleaks:allow — marcador sintético
    audit.write_text(text, encoding="utf-8")

    base = 1_797_940_800_000  # 2026-12-22T12:00:00Z em ms (mesmo instante dos ts da auditoria)
    isolation = {"method": "PATCH", "status": 200, "ts_ms": base + (1_000 if patch_before_approval else 3_000),
                 "traffic_after": [{"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", "revision": HEALTHY_REVISION, "percent": 100}]}
    restore = {"method": "PATCH", "status": 200, "ts_ms": base + 50_000,
               "traffic_after": [{"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST", "percent": 100}]}
    calls = [isolation] + ([restore] if rollback else [])
    abuse = [{"probe_id": "wl-rb-unsigned", "status": 401 if abuse_passed else 202, "expected_status": [401],
              "passed": abuse_passed, "code": "invalid_signature"}]
    return analyze(
        post={"results": [{"probe_id": "wl-shell-01", "ts_ms": base}]},
        abuse=abuse, platform_calls=calls, audit_path=audit,
        ocsf_events=[{"class_uid": 2004, "time": base + 40, "finding_info": {"rule_id": "KW-WORKLOAD-WEBSHELL"}}],
        approval={"ts_ms": base + 2_500}, expect_rollback=rollback, secrets_to_hide=["approver-secret"],
    )


def test_report_passes_on_clean_run(tmp_path):
    report = _scenario(tmp_path)
    assert report.passed, to_markdown(report)
    md = to_markdown(report)
    assert "PASSOU" in md and "40 ms" in md and "lab-app-00001-old" in md


def test_report_fails_if_platform_changed_before_human_approval(tmp_path):
    assert not _scenario(tmp_path, patch_before_approval=True).passed


def test_report_fails_if_any_abuse_attempt_succeeded(tmp_path):
    assert not _scenario(tmp_path, abuse_passed=False).passed


def test_report_fails_on_key_material_in_logs(tmp_path):
    report = _scenario(tmp_path, leak=True)
    assert not report.passed and report.hygiene_leaks


def test_report_without_rollback_expects_single_change(tmp_path):
    assert _scenario(tmp_path, rollback=False).passed
