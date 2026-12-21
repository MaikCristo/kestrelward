"""Testes da autorização de escopo assinada (Ed25519)."""

import time

import pytest

import ed25519_pure as ed
import scope_grant as sg


def _make_grant(targets=("localhost",), techniques=("health_probe", "canary_discovery"),
                not_before=None, not_after=None, max_requests=50):
    now = int(time.time())
    return sg.ScopeGrant(
        version=sg.GRANT_VERSION,
        subject="red-team-test",
        targets=tuple(targets),
        allowed_techniques=tuple(techniques),
        engagement_id="eng-test-001",
        not_before=now - 10 if not_before is None else not_before,
        not_after=now + 3600 if not_after is None else not_after,
        max_requests=max_requests,
        nonce="deadbeef",
    )


def test_issue_and_verify_roundtrip():
    seed = ed.generate_seed()
    pk = ed.derive_public_key(seed)
    grant = _make_grant()
    envelope = sg.issue_grant(grant, seed)
    verified = sg.verify_grant(envelope, pk)
    assert verified.subject == "red-team-test"
    assert verified.target_hosts == frozenset({"localhost"})
    assert "health_probe" in verified.allowed_techniques


def test_tampered_target_breaks_signature():
    seed = ed.generate_seed()
    pk = ed.derive_public_key(seed)
    envelope = sg.issue_grant(_make_grant(targets=("localhost",)), seed)
    # Atacante adiciona um alvo não autorizado após a assinatura.
    envelope["grant"]["targets"] = ["localhost", "evil.example.com"]
    with pytest.raises(sg.ScopeGrantError):
        sg.verify_grant(envelope, pk)


def test_tampered_technique_breaks_signature():
    seed = ed.generate_seed()
    pk = ed.derive_public_key(seed)
    envelope = sg.issue_grant(_make_grant(techniques=("health_probe",)), seed)
    envelope["grant"]["allowed_techniques"] = ["health_probe", "canary_reuse"]
    with pytest.raises(sg.ScopeGrantError):
        sg.verify_grant(envelope, pk)


def test_wrong_public_key_rejected():
    seed = ed.generate_seed()
    envelope = sg.issue_grant(_make_grant(), seed)
    other_pk = ed.derive_public_key(ed.generate_seed())
    with pytest.raises(sg.ScopeGrantError):
        sg.verify_grant(envelope, other_pk)


def test_embedded_key_mismatch_rejected():
    seed = ed.generate_seed()
    pk = ed.derive_public_key(seed)
    envelope = sg.issue_grant(_make_grant(), seed)
    # Chave embutida divergente da confiável deve ser recusada de imediato.
    envelope["public_key"] = ed.derive_public_key(ed.generate_seed()).hex()
    with pytest.raises(sg.ScopeGrantError):
        sg.verify_grant(envelope, pk)


def test_malformed_envelope_rejected():
    pk = ed.derive_public_key(ed.generate_seed())
    with pytest.raises(sg.ScopeGrantError):
        sg.verify_grant({"grant": {}}, pk)
    with pytest.raises(sg.ScopeGrantError):
        sg.verify_grant({"not": "an envelope"}, pk)


def test_load_public_key_failclosed(monkeypatch):
    monkeypatch.delenv(sg.PUBLIC_KEY_ENV, raising=False)
    with pytest.raises(sg.ScopeGrantError):
        sg.load_public_key(None)
    with pytest.raises(sg.ScopeGrantError):
        sg.load_public_key("nao-e-hex")


def test_target_normalization_accepts_url_and_host():
    assert sg._normalize_target("http://localhost:8080/x") == "localhost"
    assert sg._normalize_target("Localhost:8080") == "localhost"
    assert sg._normalize_target("HOST.internal") == "host.internal"
