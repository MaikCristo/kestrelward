"""
KestrelWard.Posture — adaptadores por provedor (Etapa 17).

Cada adaptador recebe um dicionário com a configuração exportada (read-only, fornecida pelo operador) no formato
nativo-ish do provedor e o normaliza para `PostureSnapshot`. Cobertos: AWS, GCP, Azure, Cloudflare e nginx — a regra
multi-nuvem do projeto (nenhuma integração é só de uma nuvem). `load_snapshot` despacha pelo campo `provider`.

Honestidade: os adaptadores mapeiam os CAMPOS que as checagens usam, não toda a API do provedor. O parser de nginx é
best-effort para padrões comuns (não é um parser completo de configuração).
"""

from __future__ import annotations

import re

from posture_model import AppEdge, Database, PostureSnapshot, StorageBucket, TlsEndpoint

_TLS_TOKENS = {
    "1.0": "1.0", "1.1": "1.1", "1.2": "1.2", "1.3": "1.3",
    "tls_1_0": "1.0", "tls_1_1": "1.1", "tls_1_2": "1.2", "tls_1_3": "1.3",
    "tls1_0": "1.0", "tls1_1": "1.1", "tls1_2": "1.2", "tls1_3": "1.3",
    "tlsv1": "1.0", "tlsv1.1": "1.1", "tlsv1.2": "1.2", "tlsv1.3": "1.3",
}


def _norm_tls(token: str | None) -> str | None:
    """Normaliza um token de versão TLS de qualquer provedor para '1.0'..'1.3' (ou None se desconhecido)."""
    if not token:
        return None
    return _TLS_TOKENS.get(str(token).strip().lower())


def _edges_from(raw: dict) -> list[AppEdge]:
    """Bordas KestrelWard são declaradas de forma única em todos os provedores (campo `edges`)."""
    out: list[AppEdge] = []
    for e in raw.get("edges", []):
        out.append(AppEdge(
            name=e.get("name", "edge"),
            kestrelward_enabled=bool(e.get("kestrelward_enabled", False)),
            monitor_only_optins=dict(e.get("monitor_only_optins", {})),
        ))
    return out


# --------------------------------------------------------------------------- #
# Normalizado (pass-through) — útil para testes e para quem já exporta no formato KestrelWard.
# --------------------------------------------------------------------------- #

def from_normalized(raw: dict) -> PostureSnapshot:
    return PostureSnapshot(
        provider=raw.get("provider", "normalized"),
        environment=raw.get("environment", ""),
        tls_endpoints=[TlsEndpoint(
            name=t.get("name", "?"), https_enforced=bool(t.get("https_enforced", False)),
            min_tls_version=_norm_tls(t.get("min_tls_version")), hsts=bool(t.get("hsts", False)),
        ) for t in raw.get("tls_endpoints", [])],
        buckets=[StorageBucket(
            name=b.get("name", "?"), public_access_blocked=bool(b.get("public_access_blocked", False)),
            public_read=bool(b.get("public_read", False)), public_write=bool(b.get("public_write", False)),
        ) for b in raw.get("buckets", [])],
        databases=[Database(
            name=d.get("name", "?"), public_ingress=bool(d.get("public_ingress", False)),
            tls_required=bool(d.get("tls_required", False)), open_cidrs=tuple(d.get("open_cidrs", [])),
        ) for d in raw.get("databases", [])],
        edges=_edges_from(raw),
    )


# --------------------------------------------------------------------------- #
# AWS
# --------------------------------------------------------------------------- #

def _aws_min_tls(ssl_policy: str | None) -> str | None:
    if not ssl_policy:
        return None
    s = ssl_policy.lower()
    for tok, ver in (("1-2", "1.2"), ("1-1", "1.1"), ("1-0", "1.0"), ("tls13", "1.3")):
        if tok in s:
            return ver
    return None


def from_aws(raw: dict) -> PostureSnapshot:
    snap = PostureSnapshot(provider="aws", environment=raw.get("environment", ""), edges=_edges_from(raw))

    for b in raw.get("s3_buckets", []):
        pab = b.get("PublicAccessBlock", {})
        blocked = all(bool(pab.get(k, False)) for k in
                      ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"))
        read = write = bool(b.get("PolicyIsPublic", False))
        for g in b.get("Grants", []):
            if str(g.get("Grantee", "")).lower() in ("allusers", "allauthenticatedusers"):
                perm = str(g.get("Permission", "")).upper()
                read = read or perm in ("READ", "READ_ACP", "FULL_CONTROL")
                write = write or perm in ("WRITE", "WRITE_ACP", "FULL_CONTROL")
        snap.buckets.append(StorageBucket(b.get("Name", "?"), blocked, read, write))

    for db in raw.get("rds_instances", []):
        snap.databases.append(Database(
            name=db.get("DBInstanceIdentifier", "?"),
            public_ingress=bool(db.get("PubliclyAccessible", False)),
            tls_required=bool(db.get("TlsRequired", False)),
            open_cidrs=tuple(db.get("IngressCidrs", [])),
        ))

    for lb in raw.get("load_balancers", []):
        https = any(str(li.get("Protocol", "")).upper() == "HTTPS" for li in lb.get("Listeners", []))
        mins = [_aws_min_tls(li.get("SslPolicy")) for li in lb.get("Listeners", []) if li.get("SslPolicy")]
        mins = [m for m in mins if m]
        snap.tls_endpoints.append(TlsEndpoint(
            name=lb.get("Name", "?"),
            https_enforced=bool(lb.get("RedirectHttpToHttps", False)) and https,
            min_tls_version=min(mins) if mins else None,
            hsts=bool(lb.get("Hsts", False)),
        ))
    return snap


# --------------------------------------------------------------------------- #
# GCP
# --------------------------------------------------------------------------- #

def from_gcp(raw: dict) -> PostureSnapshot:
    snap = PostureSnapshot(provider="gcp", environment=raw.get("environment", ""), edges=_edges_from(raw))

    for b in raw.get("gcs_buckets", []):
        iam_cfg = b.get("iamConfiguration", {})
        blocked = iam_cfg.get("publicAccessPrevention") == "enforced"
        read = write = False
        for m in b.get("iam_members", []):
            member, _, role = str(m).partition(":")
            if member in ("allUsers", "allAuthenticatedUsers"):
                r = role.lower()
                read = read or ("view" in r or "reader" in r or "objectviewer" in r or "admin" in r)
                write = write or ("admin" in r or "creator" in r or "writer" in r or "owner" in r)
        snap.buckets.append(StorageBucket(b.get("name", "?"), blocked, read, write))

    for inst in raw.get("cloudsql_instances", []):
        ipc = inst.get("settings", {}).get("ipConfiguration", {})
        nets = [n.get("value", "") for n in ipc.get("authorizedNetworks", [])]
        snap.databases.append(Database(
            name=inst.get("name", "?"),
            public_ingress=bool(ipc.get("ipv4Enabled", False)) and bool(nets),
            tls_required=bool(ipc.get("requireSsl", False)),
            open_cidrs=tuple(nets),
        ))

    for t in raw.get("tls_endpoints", []):
        snap.tls_endpoints.append(TlsEndpoint(
            name=t.get("name", "?"),
            https_enforced=bool(t.get("httpsRedirect", False)),
            min_tls_version=_norm_tls(t.get("minTlsVersion")),
            hsts=bool(t.get("hsts", False)),
        ))
    return snap


# --------------------------------------------------------------------------- #
# Azure
# --------------------------------------------------------------------------- #

def from_azure(raw: dict) -> PostureSnapshot:
    snap = PostureSnapshot(provider="azure", environment=raw.get("environment", ""), edges=_edges_from(raw))

    for sa in raw.get("storage_accounts", []):
        allow_public = bool(sa.get("allowBlobPublicAccess", False))
        read = any(str(c.get("publicAccess", "None")).lower() in ("blob", "container")
                   for c in sa.get("containers", []))
        snap.buckets.append(StorageBucket(sa.get("name", "?"), public_access_blocked=not allow_public,
                                          public_read=read and allow_public, public_write=False))

    for sql in raw.get("sql_servers", []):
        rules = sql.get("firewallRules", [])
        open_all = any(r.get("startIpAddress") == "0.0.0.0" and r.get("endIpAddress") in ("0.0.0.0", "255.255.255.255")
                       for r in rules)
        public = str(sql.get("publicNetworkAccess", "Disabled")).lower() == "enabled"
        snap.databases.append(Database(
            name=sql.get("name", "?"),
            public_ingress=public and open_all,
            tls_required=_norm_tls(sql.get("minimalTlsVersion")) is not None,
            open_cidrs=("0.0.0.0/0",) if open_all else (),
        ))

    for fe in raw.get("frontends", []):
        snap.tls_endpoints.append(TlsEndpoint(
            name=fe.get("name", "?"),
            https_enforced=bool(fe.get("httpsOnly", False)),
            min_tls_version=_norm_tls(fe.get("minProtocolVersion")),
            hsts=bool(fe.get("hsts", False)),
        ))
    return snap


# --------------------------------------------------------------------------- #
# Cloudflare
# --------------------------------------------------------------------------- #

def from_cloudflare(raw: dict) -> PostureSnapshot:
    snap = PostureSnapshot(provider="cloudflare", environment=raw.get("environment", ""), edges=_edges_from(raw))
    for zone in raw.get("zones", []):
        s = zone.get("settings", {})
        ssl_mode = str(s.get("ssl", "off")).lower()
        hsts = bool(s.get("security_header", {}).get("strict_transport_security", {}).get("enabled", False))
        # 'flexible' cifra só até a Cloudflare; da Cloudflare à origem vai em texto-claro — não conta como forçado.
        snap.tls_endpoints.append(TlsEndpoint(
            name=zone.get("name", "?"),
            https_enforced=bool(s.get("always_use_https", False)) and ssl_mode in ("full", "strict"),
            min_tls_version=_norm_tls(s.get("min_tls_version")),
            hsts=hsts,
        ))
    return snap


# --------------------------------------------------------------------------- #
# nginx (best-effort)
# --------------------------------------------------------------------------- #

def parse_nginx_text(text: str) -> PostureSnapshot:
    """Parser best-effort de nginx.conf para os campos de TLS (não é um parser completo)."""
    snap = PostureSnapshot(provider="nginx")
    redirects_https = bool(re.search(r"return\s+30[12]\s+https://", text))
    global_hsts = "strict-transport-security" in text.lower()

    # Divide em blocos 'server { ... }' de forma ingênua (sem aninhamento de blocos no server).
    for block in re.findall(r"server\s*\{(.*?)\}", text, flags=re.DOTALL):
        is_ssl = bool(re.search(r"listen[^;]*\bssl\b", block) or re.search(r"listen\s+443", block))
        if not is_ssl:
            continue
        name_m = re.search(r"server_name\s+([^;]+);", block)
        name = name_m.group(1).strip().split()[0] if name_m else "nginx-server"
        proto_m = re.search(r"ssl_protocols\s+([^;]+);", block)
        min_ver = None
        if proto_m:
            vers = [_norm_tls(p) for p in proto_m.group(1).split()]
            vers = [v for v in vers if v]
            min_ver = min(vers) if vers else None
        hsts = global_hsts or "strict-transport-security" in block.lower()
        snap.tls_endpoints.append(TlsEndpoint(name=name, https_enforced=redirects_https,
                                              min_tls_version=min_ver, hsts=hsts))
    return snap


def from_nginx(raw: dict) -> PostureSnapshot:
    if "config" in raw:
        snap = parse_nginx_text(raw["config"])
        snap.environment = raw.get("environment", "")
        snap.edges = _edges_from(raw)
        return snap
    # Forma estruturada (já parseada pelo operador).
    return from_normalized({**raw, "provider": "nginx"})


_ADAPTERS = {
    "aws": from_aws, "gcp": from_gcp, "azure": from_azure,
    "cloudflare": from_cloudflare, "nginx": from_nginx, "normalized": from_normalized,
}


def load_snapshot(raw: dict) -> PostureSnapshot:
    """Despacha pelo campo `provider` (padrão 'normalized'). Para multi-nuvem, ver `load_many`."""
    provider = str(raw.get("provider", "normalized")).lower()
    adapter = _ADAPTERS.get(provider)
    if adapter is None:
        raise ValueError(f"provedor desconhecido: {provider!r}. Conhecidos: {sorted(_ADAPTERS)}")
    return adapter(raw)


def load_many(raws: list[dict]) -> PostureSnapshot:
    """Normaliza e une vários snapshots (uma avaliação multi-nuvem de uma vez)."""
    merged = PostureSnapshot(provider="multi")
    for raw in raws:
        merged = merged.merge(load_snapshot(raw))
    merged.provider = "multi"
    return merged
