"""Testes da Etapa 17: checagem de postura multi-nuvem (modelo, regras, adaptadores, CLI)."""

import json

import pytest

import posture_scan
from posture_checks import (
    RECOMMENDED_OPTINS,
    check_buckets,
    check_databases,
    check_kestrelward_optin,
    check_tls,
    run_all,
)
from posture_model import (
    HIGH,
    INFO,
    MEDIUM,
    AppEdge,
    Database,
    PostureSnapshot,
    StorageBucket,
    TlsEndpoint,
    severity_rank,
)
from posture_providers import (
    from_aws,
    from_azure,
    from_cloudflare,
    from_gcp,
    from_nginx,
    load_many,
    load_snapshot,
    parse_nginx_text,
)


def _rules(findings):
    return {f.rule_id for f in findings}


# --------------------------------------------------------------------------- #
# Regras — TLS
# --------------------------------------------------------------------------- #

def test_tls_flags_plaintext_and_weak_version():
    snap = PostureSnapshot(tls_endpoints=[TlsEndpoint("lb", https_enforced=False, min_tls_version="1.0")])
    rules = _rules(check_tls(snap))
    assert "KW-POSTURE-TLS-PLAINTEXT" in rules and "KW-POSTURE-TLS-WEAK-VERSION" in rules


def test_tls_clean_endpoint_only_flags_nothing_high():
    snap = PostureSnapshot(tls_endpoints=[TlsEndpoint("lb", https_enforced=True, min_tls_version="1.3", hsts=True)])
    assert check_tls(snap) == []


def test_tls_unknown_version_is_low_and_missing_hsts_is_low():
    snap = PostureSnapshot(tls_endpoints=[TlsEndpoint("lb", https_enforced=True, min_tls_version=None, hsts=False)])
    rules = _rules(check_tls(snap))
    assert rules == {"KW-POSTURE-TLS-VERSION-UNKNOWN", "KW-POSTURE-TLS-NO-HSTS"}


# --------------------------------------------------------------------------- #
# Regras — buckets
# --------------------------------------------------------------------------- #

def test_bucket_public_read_and_write_are_high():
    snap = PostureSnapshot(buckets=[StorageBucket("b", public_read=True, public_write=True)])
    rules = _rules(check_buckets(snap))
    assert "KW-POSTURE-BUCKET-PUBLIC-READ" in rules and "KW-POSTURE-BUCKET-PUBLIC-WRITE" in rules


def test_bucket_without_public_block_is_medium_defense_in_depth():
    snap = PostureSnapshot(buckets=[StorageBucket("b", public_access_blocked=False)])
    findings = check_buckets(snap)
    assert [f.severity for f in findings] == [MEDIUM]
    assert findings[0].rule_id == "KW-POSTURE-BUCKET-NO-PUBLIC-BLOCK"


def test_private_bucket_with_block_is_clean():
    snap = PostureSnapshot(buckets=[StorageBucket("b", public_access_blocked=True)])
    assert check_buckets(snap) == []


# --------------------------------------------------------------------------- #
# Regras — banco de dados
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("cidr", ["0.0.0.0/0", "0.0.0.0/1"])
def test_db_open_cidr_is_high(cidr):
    snap = PostureSnapshot(databases=[Database("db", tls_required=True, open_cidrs=(cidr,))])
    assert "KW-POSTURE-DB-PUBLIC-INGRESS" in _rules(check_databases(snap))


def test_db_private_cidr_is_not_flagged_as_open():
    snap = PostureSnapshot(databases=[Database("db", tls_required=True, open_cidrs=("10.0.0.0/8",))])
    assert check_databases(snap) == []


def test_db_without_tls_is_high():
    snap = PostureSnapshot(databases=[Database("db", public_ingress=False, tls_required=False)])
    assert _rules(check_databases(snap)) == {"KW-POSTURE-DB-NO-TLS"}


# --------------------------------------------------------------------------- #
# Regras — opt-in da borda
# --------------------------------------------------------------------------- #

def test_edge_without_kestrelward_is_medium():
    snap = PostureSnapshot(edges=[AppEdge("api", kestrelward_enabled=False)])
    findings = check_kestrelward_optin(snap)
    assert [f.rule_id for f in findings] == ["KW-POSTURE-EDGE-DISABLED"]


def test_edge_with_optins_off_is_info_only():
    snap = PostureSnapshot(edges=[AppEdge("api", kestrelward_enabled=True,
                                          monitor_only_optins={o: False for o in RECOMMENDED_OPTINS})])
    findings = check_kestrelward_optin(snap)
    assert len(findings) == len(RECOMMENDED_OPTINS)
    assert all(f.severity == INFO for f in findings)


def test_edge_fully_enabled_is_clean():
    snap = PostureSnapshot(edges=[AppEdge("api", kestrelward_enabled=True,
                                          monitor_only_optins={o: True for o in RECOMMENDED_OPTINS})])
    assert check_kestrelward_optin(snap) == []


# --------------------------------------------------------------------------- #
# Adaptadores por provedor
# --------------------------------------------------------------------------- #

def test_aws_adapter_maps_public_bucket_and_open_rds():
    snap = from_aws({
        "provider": "aws",
        "s3_buckets": [{"Name": "logs", "PublicAccessBlock": {}, "Grants": [{"Grantee": "AllUsers", "Permission": "READ"}]}],
        "rds_instances": [{"DBInstanceIdentifier": "pg", "PubliclyAccessible": True, "TlsRequired": True}],
        "load_balancers": [{"Name": "alb", "RedirectHttpToHttps": True, "Hsts": True,
                            "Listeners": [{"Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06"}]}],
    })
    assert snap.buckets[0].public_read and not snap.buckets[0].public_access_blocked
    assert snap.databases[0].public_ingress
    assert snap.tls_endpoints[0].https_enforced and snap.tls_endpoints[0].min_tls_version == "1.2"


def test_gcp_adapter_maps_allusers_and_cloudsql_open_network():
    snap = from_gcp({
        "provider": "gcp",
        "gcs_buckets": [{"name": "assets", "iamConfiguration": {"publicAccessPrevention": "inherited"},
                         "iam_members": ["allUsers:roles/storage.objectViewer"]}],
        "cloudsql_instances": [{"name": "db", "settings": {"ipConfiguration": {
            "ipv4Enabled": True, "requireSsl": True, "authorizedNetworks": [{"value": "0.0.0.0/0"}]}}}],
        "tls_endpoints": [{"name": "lb", "httpsRedirect": True, "minTlsVersion": "TLS_1_2", "hsts": True}],
    })
    assert snap.buckets[0].public_read and not snap.buckets[0].public_access_blocked
    assert snap.databases[0].public_ingress and "0.0.0.0/0" in snap.databases[0].open_cidrs
    assert snap.tls_endpoints[0].min_tls_version == "1.2"
    assert "KW-POSTURE-DB-PUBLIC-INGRESS" in _rules(run_all(snap))


def test_azure_adapter_maps_blob_public_and_sql_firewall():
    snap = from_azure({
        "provider": "azure",
        "storage_accounts": [{"name": "sa", "allowBlobPublicAccess": True,
                              "containers": [{"name": "c", "publicAccess": "Blob"}]}],
        "sql_servers": [{"name": "sql", "publicNetworkAccess": "Enabled", "minimalTlsVersion": "1.2",
                         "firewallRules": [{"startIpAddress": "0.0.0.0", "endIpAddress": "0.0.0.0"}]}],
        "frontends": [{"name": "fd", "httpsOnly": True, "minProtocolVersion": "TLS1_2", "hsts": True}],
    })
    assert snap.buckets[0].public_read
    assert snap.databases[0].public_ingress and snap.databases[0].tls_required
    assert snap.tls_endpoints[0].https_enforced and snap.tls_endpoints[0].min_tls_version == "1.2"


def test_cloudflare_flexible_ssl_is_not_enforced():
    flexible = from_cloudflare({"provider": "cloudflare", "zones": [
        {"name": "ex.test", "settings": {"ssl": "flexible", "always_use_https": True, "min_tls_version": "1.2"}}]})
    assert not flexible.tls_endpoints[0].https_enforced  # flexible != forçado de ponta a ponta
    strict = from_cloudflare({"provider": "cloudflare", "zones": [
        {"name": "ex.test", "settings": {"ssl": "strict", "always_use_https": True, "min_tls_version": "1.2",
                                         "security_header": {"strict_transport_security": {"enabled": True}}}}]})
    assert strict.tls_endpoints[0].https_enforced and strict.tls_endpoints[0].hsts


def test_nginx_parser_extracts_ssl_server():
    cfg = """
    server { listen 80; server_name ex.test; return 301 https://$host$request_uri; }
    server {
        listen 443 ssl;
        server_name ex.test;
        ssl_protocols TLSv1.2 TLSv1.3;
        add_header Strict-Transport-Security "max-age=63072000";
        location / { proxy_pass http://app; }
    }
    """
    snap = parse_nginx_text(cfg)
    assert len(snap.tls_endpoints) == 1
    ep = snap.tls_endpoints[0]
    assert ep.name == "ex.test" and ep.https_enforced and ep.min_tls_version == "1.2" and ep.hsts


def test_nginx_weak_protocol_is_flagged_end_to_end():
    snap = from_nginx({"provider": "nginx",
                       "config": "server { listen 443 ssl; server_name a.test; ssl_protocols TLSv1 TLSv1.1; }"})
    assert snap.tls_endpoints[0].min_tls_version == "1.0"
    assert "KW-POSTURE-TLS-WEAK-VERSION" in _rules(run_all(snap))


# --------------------------------------------------------------------------- #
# load_snapshot / load_many / CLI
# --------------------------------------------------------------------------- #

def test_load_snapshot_rejects_unknown_provider():
    with pytest.raises(ValueError):
        load_snapshot({"provider": "oraculo-magico"})


def test_load_many_merges_clouds():
    merged = load_many([
        {"provider": "aws", "s3_buckets": [{"Name": "b", "PublicAccessBlock": {}, "Grants": []}]},
        {"provider": "gcp", "cloudsql_instances": [{"name": "db", "settings": {"ipConfiguration": {}}}]},
    ])
    assert merged.provider == "multi"
    assert len(merged.buckets) == 1 and len(merged.databases) == 1


def test_cli_fails_on_high_and_writes_reports(tmp_path):
    snap = {"provider": "normalized", "environment": "sectest",
            "databases": [{"name": "db", "public_ingress": True, "tls_required": False}]}
    snap_path = tmp_path / "snap.json"
    snap_path.write_text(json.dumps(snap), encoding="utf-8")
    out_md, out_json = tmp_path / "r.md", tmp_path / "r.json"
    rc = posture_scan.main(["--snapshot", str(snap_path), "--out", str(out_md), "--json", str(out_json)])
    assert rc == 1  # há achado HIGH
    assert "sectest" in out_md.read_text(encoding="utf-8")
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert any(f["rule_id"] == "KW-POSTURE-DB-PUBLIC-INGRESS" for f in data)


def test_cli_passes_on_clean_snapshot(tmp_path):
    snap = {"provider": "normalized",
            "buckets": [{"name": "b", "public_access_blocked": True}],
            "databases": [{"name": "db", "public_ingress": False, "tls_required": True}],
            "tls_endpoints": [{"name": "lb", "https_enforced": True, "min_tls_version": "1.3", "hsts": True}],
            "edges": [{"name": "api", "kestrelward_enabled": True,
                       "monitor_only_optins": {o: True for o in RECOMMENDED_OPTINS}}]}
    snap_path = tmp_path / "snap.json"
    snap_path.write_text(json.dumps(snap), encoding="utf-8")
    assert posture_scan.main(["--snapshot", str(snap_path)]) == 0


def test_severity_rank_orders_correctly():
    assert severity_rank(HIGH) > severity_rank(MEDIUM) > severity_rank(INFO)
