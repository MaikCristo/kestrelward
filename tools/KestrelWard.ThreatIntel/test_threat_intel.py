"""Testes do job de threat-intel (Etapa 13). Rodar a partir deste diretório: python -m pytest -q."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import ed25519_pure
import intel_feeds
import intel_promote
from intel_feeds import FEEDS, load_all, parse_cisa_kev, parse_greynoise
from intel_model import IntelRecord, KIND_CVE, KIND_IP, KIND_URL, KIND_TECHNIQUE
from intel_propose import build_proposals, render_signature_yaml, _path_phrase_from_url
from intel_store import IntelStore


# ------------------------------- modelo -------------------------------

def test_record_validation_catches_bad_fields():
    good = IntelRecord(source="s", kind=KIND_CVE, ident="CVE-2026-0001", title="x")
    assert good.validate() == []
    bad = IntelRecord(source="s", kind="weird", ident="", cwe=("notacwe",), severity=9)
    errs = bad.validate()
    assert any("kind" in e for e in errs)
    assert any("ident" in e for e in errs)
    assert any("CWE" in e for e in errs)
    assert any("severity" in e for e in errs)


def test_content_hash_ignores_ingested_at():
    a = IntelRecord(source="s", kind=KIND_IP, ident="192.0.2.1", ingested_at="2026-01-01T00:00:00Z")
    b = IntelRecord(source="s", kind=KIND_IP, ident="192.0.2.1", ingested_at="2026-12-31T00:00:00Z")
    assert a.content_hash() == b.content_hash()


# ------------------------------- feeds -------------------------------

def test_all_feeds_parse_their_fixtures():
    records, warnings = load_all(live=False)
    assert warnings == []
    by_source = {}
    for r in records:
        by_source.setdefault(r.source, 0)
        by_source[r.source] += 1
        assert r.validate() == []
    assert by_source == {"cisa-kev": 2, "nvd": 1, "mitre-attack": 2, "abusech-urlhaus": 2, "greynoise": 2}


def test_kev_marks_known_exploited_and_max_severity():
    recs = parse_cisa_kev(json.loads((intel_feeds.FIXTURES_DIR / "cisa-kev.json").read_text(encoding="utf-8")))
    assert all(r.severity == 5 for r in recs)
    assert all("known-exploited" in r.tags for r in recs)
    assert any("ransomware" in r.tags for r in recs)


def test_nvd_maps_cvss_to_severity_and_cwe():
    records, _ = load_all(["nvd"], live=False)
    r = records[0]
    assert r.ident == "CVE-2026-40055"
    assert r.severity == 5  # baseScore 9.8 -> crítica
    assert "CWE-89" in r.cwe


def test_mitre_ignores_non_attack_patterns():
    records, _ = load_all(["mitre-attack"], live=False)
    idents = {r.ident for r in records}
    assert idents == {"T1190", "T1499.002"}  # intrusion-set descartado


def test_greynoise_without_api_key_is_skipped_in_live_mode(monkeypatch):
    monkeypatch.delenv(intel_feeds.GREYNOISE_API_KEY_ENV, raising=False)
    records, warnings = load_all(["greynoise"], live=True)
    assert records == []
    assert any("greynoise" in w.lower() and "key" in w.lower() for w in warnings)


def test_unknown_feed_becomes_warning_not_crash():
    records, warnings = load_all(["does-not-exist"], live=False)
    assert records == []
    assert any("desconhecido" in w for w in warnings)


def test_no_feed_fetches_network_in_fixture_mode(monkeypatch):
    # Se algum feed tentar abrir a rede em modo fixture, o teste falha.
    def _boom(*a, **k):
        raise AssertionError("modo fixture não pode tocar a rede")
    monkeypatch.setattr("urllib.request.urlopen", _boom)
    records, warnings = load_all(live=False)
    assert len(records) == 9


# ------------------------------- store -------------------------------

def test_store_dedup_and_idempotency(tmp_path):
    store = IntelStore(tmp_path / "intel.jsonl")
    recs, _ = load_all(live=False)
    first = store.append(recs)
    assert first["added"] == 9 and first["unchanged"] == 0
    second = store.append(recs)
    assert second["added"] == 0 and second["unchanged"] == 9
    assert store.verify_chain() == []


def test_store_appends_only_changed_records(tmp_path):
    store = IntelStore(tmp_path / "intel.jsonl")
    r1 = IntelRecord(source="s", kind=KIND_IP, ident="192.0.2.1", severity=3)
    store.append([r1])
    r2 = IntelRecord(source="s", kind=KIND_IP, ident="192.0.2.1", severity=4)  # mudou a severidade
    res = store.append([r2])
    assert res["added"] == 1
    assert store.latest_records()[0].severity == 4


def test_tampering_breaks_the_chain(tmp_path):
    path = tmp_path / "intel.jsonl"
    store = IntelStore(path)
    store.append([IntelRecord(source="s", kind=KIND_IP, ident="192.0.2.1", severity=3),
                  IntelRecord(source="s", kind=KIND_IP, ident="192.0.2.2", severity=3)])
    assert store.verify_chain() == []
    lines = path.read_text(encoding="utf-8").splitlines()
    obj = json.loads(lines[0])
    obj["record"]["severity"] = 5  # adultera sem recalcular hash
    lines[0] = json.dumps(obj, sort_keys=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert store.verify_chain() != []


# ------------------------------- propose -------------------------------

def test_path_phrase_only_for_suspicious_extensions():
    assert _path_phrase_from_url("http://198.51.100.23/panel/gate.php") == "/panel/gate.php"
    assert _path_phrase_from_url("http://203.0.113.77/js/payload.js") is None  # .js não é script executável
    assert _path_phrase_from_url("http://x/") is None


def test_build_proposals_from_fixtures():
    recs, _ = load_all(live=False)
    ps = build_proposals(recs)
    phrases = {s.phrase for s in ps.signatures}
    assert "/panel/gate.php" in phrases
    rep = {r.indicator for r in ps.reputation}
    assert "192.0.2.44" in rep          # IP GreyNoise
    assert "198.51.100.23" in rep       # host URLhaus
    cov_idents = {c.ident for c in ps.coverage}
    assert "CVE-2026-31001" in cov_idents   # KEV -> nota de cobertura (CWE-22 = traversal)
    assert "T1190" in cov_idents            # técnica já coberta
    # T1499.002 não está mapeada em nenhuma família -> nota "ainda NÃO mapeada"
    note = next(c for c in ps.coverage if c.ident == "T1499.002")
    assert "NÃO mapeada" in note.message


def test_rendered_signature_yaml_is_proposed():
    recs, _ = load_all(["abusech-urlhaus"], live=False)
    ps = build_proposals(recs)
    yaml = render_signature_yaml(ps.signatures)
    assert "status: proposed" in yaml
    assert "KW-SIG-INTEL-0001" in yaml
    assert "catalog_version: 1" in yaml


def test_yaml_quote_escapes_single_quotes():
    from intel_propose import _q
    assert _q("a'b") == "'a''b'"


# ------------------------------- promote (aprovação humana) -------------------------------

def _write_proposal(tmp_path) -> Path:
    recs, _ = load_all(["abusech-urlhaus"], live=False)
    ps = build_proposals(recs)
    p = tmp_path / "prop.yaml"
    p.write_text(render_signature_yaml(ps.signatures), encoding="utf-8")
    return p


def test_approval_roundtrip_and_wrong_key_fails(tmp_path):
    prop = _write_proposal(tmp_path)
    seed = ed25519_pure.generate_seed()
    pub = ed25519_pure.derive_public_key(seed)
    approval = intel_promote.issue_approval(prop, "KW-SIG-INTEL", seed)
    assert intel_promote.verify_approval(prop, "KW-SIG-INTEL", approval, pub) == []
    other = ed25519_pure.derive_public_key(ed25519_pure.generate_seed())
    assert intel_promote.verify_approval(prop, "KW-SIG-INTEL", approval, other) != []


def test_approval_rejected_if_file_changed_after_signing(tmp_path):
    prop = _write_proposal(tmp_path)
    seed = ed25519_pure.generate_seed()
    pub = ed25519_pure.derive_public_key(seed)
    approval = intel_promote.issue_approval(prop, "KW-SIG-INTEL", seed)
    prop.write_text(prop.read_text(encoding="utf-8") + "\n# alteração furtiva\n", encoding="utf-8")
    problems = intel_promote.verify_approval(prop, "KW-SIG-INTEL", approval, pub)
    assert any("hash" in p for p in problems)


def test_promote_flips_status_and_drops_warning(tmp_path):
    prop = _write_proposal(tmp_path)
    out = tmp_path / "approved.yaml"
    intel_promote.promote(prop, out)
    text = out.read_text(encoding="utf-8")
    assert "status: approved" in text
    assert "status: proposed" not in text
    assert "NÃO aprovada" not in text


# ------------------------------- job -------------------------------

def test_job_run_writes_proposals_and_manifest(tmp_path):
    import intel_job
    summary = intel_job.run(None, live=False, store_path=str(tmp_path / "intel.jsonl"),
                            proposals_dir=str(tmp_path / "proposals"))
    assert summary["records_loaded"] == 9
    assert summary["proposals"]["signatures"] == 1
    assert summary["proposals"]["reputation"] == 4
    manifest = json.loads((tmp_path / "proposals" / "manifest.json").read_text(encoding="utf-8"))
    assert "review_checklist" in manifest
    assert any("NUNCA auto-aplicar" in c for c in manifest["review_checklist"])
