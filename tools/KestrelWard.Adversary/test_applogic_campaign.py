"""Testes da Etapa 17: cenários Red de lógica de negócio (travas do app, campanha, runner, prova offline)."""

import hashlib
import hmac
import json
import threading

import pytest

from applogic_campaign import (
    APPLOGIC_TECHNIQUES,
    FORGED_WEBHOOK_SIGNATURE,
    SYNTHETIC_DOMAIN,
    body_bytes,
    build_applogic_campaign,
    build_coupon_race,
    build_mass_assignment,
    build_negative_value,
    build_payment_webhook,
    run_applogic_campaign,
)
from applogic_proof import PRIVACY_CANARIES, analyze, to_markdown
from lab_backend import LabSecrets, business_response
from scope_grant import KNOWN_TECHNIQUES
from scope_guard import ScopeViolationError
from test_agent_core import _grant, _guard

LAB = LabSecrets(password="kw-synthetic-pw", signature="kw-synthetic-sig")  # kestrelward:ignore — valores sintéticos de laboratório


class BodyFakeClient:
    """Cliente de teste que aceita corpo e devolve um status fixo (não toca a rede)."""

    def __init__(self, status=200):
        self.status = status
        self.calls = []

    def send(self, method, path, headers=None, body=None):
        self.calls.append((method, path, dict(headers or {}), body))
        return (self.status, {}, "")


def _biz(method, path, body=b"", headers=None, store=None, lock=None):
    return business_response(method, path, body, headers or {}, store if store is not None else {},
                             lock or threading.Lock(), LAB)


# --------------------------------------------------------------------------- #
# Travas do APP no backend de laboratório
# --------------------------------------------------------------------------- #

def test_mass_assignment_forces_role_user_when_privileged_field_present():
    status, lock = _biz("POST", "/api/register", json.dumps({"email": "a@x.test", "role": "admin"}).encode())
    assert status == 200 and lock == "mass_assignment:forced_role_user"


def test_register_without_privileged_field_is_plain_ok():
    status, lock = _biz("POST", "/api/register", json.dumps({"email": "a@x.test"}).encode())
    assert status == 200 and lock == "register:ok"


@pytest.mark.parametrize("payload", [{"quantity": -1}, {"quantity": 0}, {"quantity": 1, "price": -5}, {"quantity": True}])
def test_negative_value_is_rejected(payload):
    status, lock = _biz("POST", "/api/orders", json.dumps(payload).encode())
    assert status == 400 and lock == "negative_value:rejected"


def test_valid_order_is_created():
    status, lock = _biz("POST", "/api/orders", json.dumps({"quantity": 2, "price": 10}).encode())
    assert status == 201 and lock == "orders:created"


def test_coupon_single_use_is_enforced_by_the_app():
    store, lock = {}, threading.Lock()
    body = json.dumps({"code": "KW-SYNTHETIC-COUPON"}).encode()
    first = _biz("POST", "/api/coupons/redeem", body, store=store, lock=lock)
    second = _biz("POST", "/api/coupons/redeem", body, store=store, lock=lock)
    third = _biz("POST", "/api/coupons/redeem", body, store=store, lock=lock)
    assert first == (200, "coupon:redeemed")
    assert second == (409, "coupon:already_used")
    assert third == (409, "coupon:already_used")


def test_webhook_rejects_forged_signature_and_accepts_valid_one():
    body = json.dumps({"event": "payment.approved"}).encode()
    forged = _biz("POST", "/api/payments/webhook", body, headers={"X-KW-Signature": FORGED_WEBHOOK_SIGNATURE})
    assert forged == (401, "payment_webhook:bad_signature")
    valid_sig = hmac.new(LAB.signature.encode(), body, hashlib.sha256).hexdigest()
    ok = _biz("POST", "/api/payments/webhook", body, headers={"X-KW-Signature": valid_sig})
    assert ok == (200, "webhook:verified")


def test_business_response_ignores_non_business_routes():
    assert _biz("GET", "/healthz") is None
    assert _biz("GET", "/api/register") is None  # só POST é rota de negócio


# --------------------------------------------------------------------------- #
# Campanha
# --------------------------------------------------------------------------- #

def test_all_applogic_techniques_are_registered_in_the_grant_schema():
    assert set(APPLOGIC_TECHNIQUES) <= KNOWN_TECHNIQUES


def test_campaign_uses_only_synthetic_markers():
    blob = json.dumps([body_bytes(p).decode() for p in build_applogic_campaign()])
    assert "example.test" in blob or SYNTHETIC_DOMAIN in blob
    # Nenhum valor que pareça real: só marcadores sintéticos.
    assert "@gmail.com" not in blob and "@example.com" not in blob


def test_mass_assignment_probes_inject_privileged_field_and_expect_edge_signal():
    probes = build_mass_assignment()
    assert all(p.technique == "mass_assignment" and p.expected_edge_signal == "KW-SIG-MASSASSIGN" for p in probes)
    bodies = json.dumps([p.json_body for p in probes])
    assert '"role": "admin"' in bodies and '"is_admin": true' in bodies


def test_negative_value_probes_have_no_edge_signal_app_decides():
    probes = build_negative_value()
    assert all(p.expected_edge_signal == "" and p.expected_app_lock == "negative_value:rejected" for p in probes)


def test_coupon_race_first_redeems_rest_already_used():
    probes = build_coupon_race(attempts=4)
    assert probes[0].expected_app_lock == "coupon:redeemed"
    assert all(p.expected_app_lock == "coupon:already_used" for p in probes[1:])
    assert len({p.json_body["code"] for p in probes}) == 1  # mesmo cupom


def test_payment_webhook_probe_carries_forged_signature_header():
    (probe,) = build_payment_webhook()
    assert probe.extra_headers["X-KW-Signature"] == FORGED_WEBHOOK_SIGNATURE
    assert probe.expected_app_lock == "payment_webhook:bad_signature"


# --------------------------------------------------------------------------- #
# Runner (com ScopeGuard de verdade)
# --------------------------------------------------------------------------- #

def test_runner_sends_probes_with_body_header_and_kw_probe(tmp_path):
    guard = _guard(tmp_path, grant=_grant(techniques=APPLOGIC_TECHNIQUES, max_requests=50))
    client = BodyFakeClient(status=200)
    records = run_applogic_campaign(client, guard, "http://localhost:8080", build_payment_webhook())
    assert len(records) == 1 and records[0]["technique"] == "payment_webhook"
    method, path, headers, body = client.calls[0]
    assert method == "POST" and "kw_probe=al-webhook-forged" in path
    assert headers["X-KW-Signature"] == FORGED_WEBHOOK_SIGNATURE and body is not None


def test_runner_is_failclosed_when_technique_not_granted(tmp_path):
    guard = _guard(tmp_path, grant=_grant(techniques=("health_probe",), max_requests=50))
    client = BodyFakeClient()
    with pytest.raises(ScopeViolationError):
        run_applogic_campaign(client, guard, "http://localhost:8080", build_mass_assignment())
    assert client.calls == []  # nada foi enviado


def test_applogic_mode_writes_run_json(tmp_path):
    import argparse

    import adversary

    guard = _guard(tmp_path, grant=_grant(techniques=APPLOGIC_TECHNIQUES, max_requests=50))
    client = BodyFakeClient(status=200)
    out = tmp_path / "run.json"
    args = argparse.Namespace(target="http://localhost:8080", json_out=out)
    assert adversary._run_applogic_mode(client, guard, args) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["target"] == "http://localhost:8080"
    assert {r["technique"] for r in payload["records"]} == set(APPLOGIC_TECHNIQUES)


# --------------------------------------------------------------------------- #
# Prova offline
# --------------------------------------------------------------------------- #

def _run_and_hits(probes, locks):
    """Monta (run_records, hits) coerentes a partir de probes e dos applock que o lab teria registrado."""
    run_records, hits = [], []
    for probe, lock in zip(probes, locks):
        run_records.append({
            "probe_id": probe.probe_id, "technique": probe.technique,
            "expected_app_lock": probe.expected_app_lock, "expected_edge_signal": probe.expected_edge_signal,
        })
        hits.append({"probe_id": probe.probe_id, "applock": lock})
    return run_records, hits


def test_proof_passes_when_lock_held_and_edge_signal_present():
    probes = build_mass_assignment() + build_negative_value()
    locks = ["mass_assignment:forced_role_user"] * 2 + ["negative_value:rejected"] * 2
    run_records, hits = _run_and_hits(probes, locks)
    ocsf = [{"detection": {"body_signatures": ["KW-SIG-MASSASSIGN-0025"]}}]
    report = analyze(run_records, hits, ocsf)
    assert report.all_passed
    md = to_markdown(report, "eng-1")
    assert "✅ PASS" in md and "mass_assignment" in md


def test_proof_fails_when_app_lock_did_not_hold():
    probes = build_negative_value()
    run_records, hits = _run_and_hits(probes, ["orders:created", "orders:created"])  # app deixou passar!
    report = analyze(run_records, hits, [])
    assert not report.all_passed
    neg = next(s for s in report.scenarios if s.technique == "negative_value")
    assert not neg.app_lock_held


def test_proof_fails_when_expected_edge_signal_is_absent():
    probes = build_mass_assignment()
    run_records, hits = _run_and_hits(probes, ["mass_assignment:forced_role_user"] * 2)
    report = analyze(run_records, hits, ocsf=[])  # borda não sinalizou
    ma = next(s for s in report.scenarios if s.technique == "mass_assignment")
    assert ma.app_lock_held and not ma.edge_signal_seen and not ma.passed


def test_proof_flags_synthetic_canary_leak_in_ocsf():
    probes = build_payment_webhook()
    run_records, hits = _run_and_hits(probes, ["payment_webhook:bad_signature"])
    ocsf = [{"detection": {}, "raw": FORGED_WEBHOOK_SIGNATURE}]
    report = analyze(run_records, hits, ocsf)
    assert not report.privacy_clean and not report.all_passed


def test_privacy_canaries_cover_the_campaign_secrets():
    assert FORGED_WEBHOOK_SIGNATURE in PRIVACY_CANARIES
