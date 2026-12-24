"""Testes do gerador de mapa do sistema. Rodam contra o repositório real (duplicam como smoke dos extratores)."""

import extractors as ex
import mapgen


ROOT = ex.repo_root()


def _ids(signals):
    return {s["id"] for s in signals}


def test_abuse_signals_have_full_metadata_and_known_entries():
    signals = ex.abuse_signals(ROOT)
    ids = _ids(signals)
    assert {"KW-AUTH-CSRF", "KW-API-BOLA", "KW-AUTH-JWT-NONE", "KW-L7-BURST", "KW-WORKLOAD-WEBSHELL"} <= ids
    by_id = {s["id"]: s for s in signals}
    # CSRF: só alerta (nunca pontua a vítima); BOLA: pontua mas não bloqueia sozinho.
    assert by_id["KW-AUTH-CSRF"]["alert_only"] is True and by_id["KW-AUTH-CSRF"]["may_block"] is False
    assert by_id["KW-API-BOLA"]["may_block"] is False
    assert by_id["KW-AUTH-JWT-NONE"]["may_block"] is True and by_id["KW-AUTH-JWT-NONE"]["severity"] == 5
    # Todo sinal tem os campos esperados.
    for s in signals:
        assert s["cwe"].startswith("CWE-") and s["mitre"].startswith("T") and s["title"]


def test_signal_code_index_covers_non_abusesignal_families():
    idx = ex.signal_code_index(ROOT)
    for prefix in ("KW-AUTH", "KW-UPLOAD", "KW-RULEVAL", "KW-SIG"):
        assert prefix in idx and idx[prefix]["count"] > 0


def test_options_include_etapa17_flags():
    opts = ex.options(ROOT)
    all_props = {(c["class"], p["name"]) for c in opts for p in c["properties"]}
    names = {n for _, n in all_props}
    assert {"BodyInspectionEnabled", "ResponseInspectionEnabled", "UploadInspectionEnabled"} <= names
    auth = next(c for c in opts if c["class"] == "AuthAbuseOptions")
    assert any(p["name"] == "CsrfDetectionEnabled" for p in auth["properties"])


def test_ocsf_fields_include_etapa17_blocks():
    fields = {f["json"] for f in ex.ocsf_fields(ROOT)}
    assert {"body_signatures", "response_findings", "upload_findings", "engagement"} <= fields


def test_catalog_families_parsed():
    fams = ex.catalog_families(ROOT)
    assert len(fams) == 28
    by_name = {f["family"]: f for f in fams}
    assert "KW-SIG-REDIRECT" in by_name
    assert by_name["KW-SIG-REDIRECT"]["owasp"].startswith("A01")
    assert all(f["rules"] > 0 for f in fams)


def test_components_graph_has_core_and_references():
    comps = {c["project"]: c for c in ex.components(ROOT)}
    assert "KestrelWard.Core" in comps
    assert comps["KestrelWard.Core"]["version"] == "0.16.1"
    assert "KestrelWard.Core" in comps["KestrelWard.Deception.Sql"]["project_references"]


def test_render_is_deterministic():
    assert mapgen.render(ROOT) == mapgen.render(ROOT)


def test_committed_map_is_in_sync_with_code():
    """Mesma invariante do gate de CI: o mapa versionado não pode estar desatualizado."""
    out = ROOT / mapgen.OUTPUT_REL
    assert out.exists(), "docs/SYSTEM-MAP.md não existe — rode mapgen.py"
    assert mapgen._norm(out.read_text(encoding="utf-8")) == mapgen._norm(mapgen.render(ROOT)), \
        "docs/SYSTEM-MAP.md desatualizado — rode: python tools/KestrelWard.Map/mapgen.py"
