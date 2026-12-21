"""Testes do Ed25519 puro (RFC 8032) — vetor fixo, consistência e interop com `cryptography`."""

import pytest

import ed25519_pure as ed

# Vetor conhecido (known-answer) gerado por esta implementação e CRUZADO com a biblioteca
# `cryptography` (pk, sig e verificação mútua conferem). Trava regressões sem depender de libs.
KA_SEED = bytes.fromhex("9d61b19deffebc3b9e60e8283e7f8f109d61b19deffebc3b9e60e8283e7f8f10")
KA_MSG = b"kestrelward-scope-grant-test"
KA_PK = bytes.fromhex("fd8c9ec927f715cc7cbebebdd270fe338d9a955cb4ed73197d6a3ff4a8a7e83b")
KA_SIG = bytes.fromhex(
    "27084e0a7f1b0beff7c175dbd2e239d068379ca5823887ff66ef5d23de410786"
    "67fd1cc14d6cb1a6872d7e7a9e7cfb81f83124213535726476b4f3b024859105"
)


def test_known_answer_vector():
    assert ed.derive_public_key(KA_SEED) == KA_PK
    assert ed.sign(KA_MSG, KA_SEED) == KA_SIG
    assert ed.verify(KA_MSG, KA_SIG, KA_PK) is True


def test_sign_verify_roundtrip():
    seed = ed.generate_seed()
    pk = ed.derive_public_key(seed)
    msg = b"autorizacao de escopo kestrelward"
    sig = ed.sign(msg, seed)
    assert ed.verify(msg, sig, pk) is True


def test_tampered_message_fails():
    seed = ed.generate_seed()
    pk = ed.derive_public_key(seed)
    sig = ed.sign(b"original", seed)
    assert ed.verify(b"original-adulterada", sig, pk) is False


def test_tampered_signature_fails():
    seed = ed.generate_seed()
    pk = ed.derive_public_key(seed)
    sig = bytearray(ed.sign(b"m", seed))
    sig[0] ^= 0x01
    assert ed.verify(b"m", bytes(sig), pk) is False


def test_wrong_key_fails():
    seed = ed.generate_seed()
    sig = ed.sign(b"m", seed)
    other_pk = ed.derive_public_key(ed.generate_seed())
    assert ed.verify(b"m", sig, other_pk) is False


def test_malformed_inputs_return_false_not_raise():
    pk = ed.derive_public_key(ed.generate_seed())
    assert ed.verify(b"m", b"curta", pk) is False
    assert ed.verify(b"m", b"\x00" * ed.SIGNATURE_BYTES, b"curta") is False


def test_non_canonical_s_rejected():
    # S >= L deve ser rejeitado (maleabilidade). Força S para L exato.
    seed = ed.generate_seed()
    pk = ed.derive_public_key(seed)
    sig = bytearray(ed.sign(b"m", seed))
    sig[32:] = ed._L.to_bytes(32, "little")  # type: ignore[attr-defined]
    assert ed.verify(b"m", bytes(sig), pk) is False


def test_interop_with_cryptography_when_available():
    crypto = pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    seed = ed.generate_seed()
    msg = b"interop"
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    cpk = sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    assert ed.derive_public_key(seed) == cpk
    # crypto verifica a nossa assinatura e vice-versa
    our_sig = ed.sign(msg, seed)
    Ed25519PublicKey.from_public_bytes(cpk).verify(our_sig, msg)
    assert ed.verify(msg, sk.sign(msg), cpk) is True
