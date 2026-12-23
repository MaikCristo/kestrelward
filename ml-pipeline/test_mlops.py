"""Testes do loop de MLOps (Etapa 14). Rodar deste diretório: python -m pytest -q.

Os módulos importam numpy/sklearn SÓ dentro das funções, então este arquivo importa com segurança mesmo sem as libs
de ML. Os testes que precisam delas usam `pytest.importorskip`, pulando de forma limpa onde não estão instaladas (o
portão do projeto para ml-pipeline é `py_compile`; a suíte completa roda onde as dependências existem)."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

import ed25519_pure
import promote_model
from model_registry import ModelRegistry, ModelVersion, matrix_fingerprint, STATUS_PRODUCTION, STATUS_ARCHIVED
from retrain_job import load_windowed_matrix, retrain, MIN_REAL_SAMPLES
from train_anomaly_detector import FEATURE_COLUMNS


def _write_ocsf(path: Path, rows: list[dict]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    return path


def _feat(entropy=2.5, length=100, ratio=0.02, rpm=10, canary=0) -> dict:
    return {"url_entropy": entropy, "payload_length": length, "special_char_ratio": ratio,
            "requests_per_minute_by_ip": rpm, "is_canary_triggered": canary}


# ------------------------------- janela deslizante (stdlib) -------------------------------

def test_windowing_excludes_events_older_than_window(tmp_path):
    now = int(time.time() * 1000)
    rows = [{"time": now - 1 * 86_400_000, "ml_features": _feat()} for _ in range(10)]
    rows += [{"time": now - 40 * 86_400_000, "ml_features": _feat()} for _ in range(7)]  # fora da janela
    matrix, window = load_windowed_matrix(_write_ocsf(tmp_path / "o.jsonl", rows), window_days=14, now_ms=now)
    assert window["events_total"] == 17
    assert window["events_in_window"] == 10
    assert len(matrix) == 10


def test_windowing_ignores_events_without_ml_features(tmp_path):
    now = int(time.time() * 1000)
    rows = [{"time": now, "ml_features": _feat()}, {"time": now, "no_features": True}]
    matrix, window = load_windowed_matrix(_write_ocsf(tmp_path / "o.jsonl", rows), window_days=14, now_ms=now)
    assert len(matrix) == 1


# ------------------------------- registro (stdlib) -------------------------------

def _mv(version: int, gap: float = 0.2) -> ModelVersion:
    return ModelVersion(version=version, status="candidate", trained_at="2026-12-23T00:00:00Z",
                        model_path=f"v{version}/model.onnx", window={}, sample_counts={"real": 100},
                        data_fingerprint="abc", metrics={"separation_gap": gap})


def test_registry_promote_sets_production_and_archives_previous(tmp_path):
    reg = ModelRegistry(tmp_path / "registry.json")
    reg.add_candidate(_mv(1))
    reg.add_candidate(_mv(2))
    assert reg.next_version() == 3
    reg.promote(1, approval={"x": 1})
    assert reg.production().version == 1
    reg.promote(2, approval={"x": 2})
    assert reg.production().version == 2
    assert reg.get(1).status == STATUS_ARCHIVED
    assert reg.get(2).status == STATUS_PRODUCTION
    # persistiu em disco
    assert ModelRegistry(tmp_path / "registry.json").production().version == 2


def test_registry_promote_unknown_version_raises(tmp_path):
    reg = ModelRegistry(tmp_path / "registry.json")
    with pytest.raises(ValueError):
        reg.promote(99, approval=None)


def test_matrix_fingerprint_is_stable_and_sensitive():
    a = [[1.0, 2.0], [3.0, 4.0]]
    assert matrix_fingerprint(a) == matrix_fingerprint([[1.0, 2.0], [3.0, 4.0]])
    assert matrix_fingerprint(a) != matrix_fingerprint([[1.0, 2.0], [3.0, 4.1]])


# ------------------------------- promoção (Ed25519, stdlib) -------------------------------

def test_model_approval_roundtrip_and_wrong_key(tmp_path):
    model = tmp_path / "model.onnx"
    model.write_bytes(b"fake-onnx-bytes")
    seed = ed25519_pure.generate_seed()
    pub = ed25519_pure.derive_public_key(seed)
    appr = promote_model.issue_approval(model, 1, seed)
    assert promote_model.verify_approval(model, 1, appr, pub) == []
    other = ed25519_pure.derive_public_key(ed25519_pure.generate_seed())
    assert promote_model.verify_approval(model, 1, appr, other) != []


def test_model_approval_rejected_if_model_changed(tmp_path):
    model = tmp_path / "model.onnx"
    model.write_bytes(b"v1-bytes")
    seed = ed25519_pure.generate_seed()
    pub = ed25519_pure.derive_public_key(seed)
    appr = promote_model.issue_approval(model, 1, seed)
    model.write_bytes(b"tampered-bytes")
    assert any("hash" in p for p in promote_model.verify_approval(model, 1, appr, pub))


def test_model_approval_rejected_for_wrong_version(tmp_path):
    model = tmp_path / "model.onnx"
    model.write_bytes(b"bytes")
    seed = ed25519_pure.generate_seed()
    appr = promote_model.issue_approval(model, 1, seed)
    assert any("vers" in p for p in promote_model.verify_approval(model, 2, appr,
                                                                  ed25519_pure.derive_public_key(seed)))


# ------------------------------- deriva / PSI (precisa numpy) -------------------------------

def test_psi_zero_for_identical_distribution():
    pytest.importorskip("numpy")
    from drift import build_baseline, psi_for_feature
    vals = [float(i % 10) for i in range(500)]
    base = build_baseline(vals, "f")
    assert psi_for_feature(base, vals) < 0.01


def test_psi_high_for_shifted_distribution():
    pytest.importorskip("numpy")
    from drift import build_baseline, psi_for_feature, classify
    ref = [float(i % 10) for i in range(500)]            # 0..9
    shifted = [float((i % 10) + 50) for i in range(500)]  # deslocado para longe
    base = build_baseline(ref, "f")
    psi = psi_for_feature(base, shifted)
    assert classify(psi) == "significant"


# ------------------------------- retrain (precisa sklearn/skl2onnx) -------------------------------

def _window_rows(n_normal, n_anom, now, shift=0.0):
    # Features contínuas e com espalhamento (como o tráfego real), para o binning por quantil ser significativo.
    import random
    rng = random.Random(1)
    rows = [{"time": now, "ml_features": _feat(
        entropy=round(rng.uniform(2.1, 3.6) + shift, 4), length=rng.randint(0, 2048),
        ratio=round(rng.uniform(0.0, 0.08), 4), rpm=rng.randint(1, 30))} for _ in range(n_normal)]
    rows += [{"time": now, "ml_features": _feat(
        entropy=round(rng.uniform(4.2, 5.8) + shift, 4), length=rng.randint(4096, 65536),
        ratio=round(rng.uniform(0.18, 0.55), 4), rpm=rng.randint(60, 300), canary=rng.choice([0, 1]))}
        for _ in range(n_anom)]
    rng.shuffle(rows)
    return rows


def test_retrain_holds_when_too_few_real_samples(tmp_path):
    pytest.importorskip("skl2onnx")
    now = int(time.time() * 1000)
    ocsf = _write_ocsf(tmp_path / "o.jsonl", _window_rows(10, 1, now))
    res = retrain(ocsf, tmp_path / "reg.json", tmp_path / "versions", 14, 0.08, allow_synthetic=False, now_ms=now)
    assert res["status"] == "hold"
    assert not (tmp_path / "reg.json").exists()  # nada registrado


def test_retrain_registers_candidate_without_promoting(tmp_path):
    pytest.importorskip("skl2onnx")
    now = int(time.time() * 1000)
    ocsf = _write_ocsf(tmp_path / "o.jsonl", _window_rows(200, 20, now))
    res = retrain(ocsf, tmp_path / "reg.json", tmp_path / "versions", 14, 0.08, allow_synthetic=False, now_ms=now)
    assert res["status"] == "candidate-registered"
    reg = ModelRegistry(tmp_path / "reg.json")
    assert reg.get(1).status == "candidate"
    assert reg.production() is None  # NUNCA promove sozinho
    assert Path(res["model_path"]).is_file()


def test_retrain_flags_drift_against_production(tmp_path):
    pytest.importorskip("skl2onnx")
    now = int(time.time() * 1000)
    reg_path, vdir = tmp_path / "reg.json", tmp_path / "versions"
    # v1 vira produção
    ocsf1 = _write_ocsf(tmp_path / "o1.jsonl", _window_rows(200, 20, now))
    retrain(ocsf1, reg_path, vdir, 14, 0.08, allow_synthetic=False, now_ms=now)
    ModelRegistry(reg_path).promote(1, approval={"test": True})
    # v2 com distribuição deslocada -> deve acusar deriva
    ocsf2 = _write_ocsf(tmp_path / "o2.jsonl", _window_rows(200, 20, now, shift=3.0))
    res = retrain(ocsf2, reg_path, vdir, 14, 0.08, allow_synthetic=False, now_ms=now)
    assert res["drift"]["overall_level"] in ("moderate", "significant")
    assert res["recommendation"]["action"] in ("recommend-promote", "hold-review")
    assert ModelRegistry(reg_path).production().version == 1  # continua v1 até aprovação humana
