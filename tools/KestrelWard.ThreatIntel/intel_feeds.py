"""Adaptadores de feed de threat-intel (Etapa 13).

Cada adaptador sabe: (1) de qual URL PÚBLICA de advisory ele lê, (2) como transformar o formato cru da fonte em
`IntelRecord` normalizado, e (3) qual fixture usar para teste offline.

Princípios de segurança desta etapa:
- **Allowlist de URL fixa no código.** Nenhum feed busca URL arbitrária; a URL de cada fonte é constante aqui.
- **Offline por padrão.** `load(...)` lê o fixture; só `load(..., live=True)` toca a rede.
- **Só leitura de JSON público.** Nenhum dado privado, PII ou segredo é enviado. GreyNoise exige API key — lida
  SOMENTE de variável de ambiente (`KW_GREYNOISE_API_KEY`), nunca de arquivo de config; sem a key, o feed ao vivo é
  pulado (usa fixture) em vez de falhar.
- **User-Agent genérico.** Nunca identifica o usuário nem o projeto do cliente.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from intel_model import (
    IntelRecord, KIND_CVE, KIND_TECHNIQUE, KIND_IP, KIND_URL,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
USER_AGENT = "KestrelWard-ThreatIntel/1.0"
HTTP_TIMEOUT_SECONDS = 20

# GreyNoise lê a key só do ambiente.
GREYNOISE_API_KEY_ENV = "KW_GREYNOISE_API_KEY"


def _sev_from_cvss(base_score) -> int | None:
    try:
        s = float(base_score)
    except (TypeError, ValueError):
        return None
    if s >= 9.0:
        return 5
    if s >= 7.0:
        return 4
    if s >= 4.0:
        return 3
    if s > 0.0:
        return 2
    return 1


def _norm_date(raw: str | None) -> str | None:
    if not raw:
        return None
    raw = raw.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S UTC", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            continue
    return raw


# ------------------------------- parsers (cru -> IntelRecord) -------------------------------

def parse_cisa_kev(raw: dict) -> list[IntelRecord]:
    out = []
    for v in raw.get("vulnerabilities", []):
        cve = v.get("cveID", "")
        if not cve:
            continue
        tags = ["known-exploited"]
        if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known":
            tags.append("ransomware")
        out.append(IntelRecord(
            source="cisa-kev", kind=KIND_CVE, ident=cve,
            title=v.get("vulnerabilityName") or v.get("shortDescription", "")[:120],
            cwe=tuple(v.get("cwes", []) or []),
            refs=tuple(u for u in [v.get("notes")] if u and u.startswith("http")),
            published=_norm_date(v.get("dateAdded")),
            severity=5,  # KEV = explorado no mundo real: tratamos como severidade máxima.
            tags=tuple(tags),
            extra={"vendor": v.get("vendorProject"), "product": v.get("product")},
        ))
    return out


def parse_nvd(raw: dict) -> list[IntelRecord]:
    out = []
    for item in raw.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cid = cve.get("id", "")
        if not cid:
            continue
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        cwes = []
        for w in cve.get("weaknesses", []):
            for d in w.get("description", []):
                val = d.get("value", "")
                if val.startswith("CWE-"):
                    cwes.append(val)
        base = None
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(key)
            if arr:
                base = arr[0].get("cvssData", {}).get("baseScore")
                break
        out.append(IntelRecord(
            source="nvd", kind=KIND_CVE, ident=cid, title=desc[:160],
            cwe=tuple(dict.fromkeys(cwes)),
            refs=tuple(r.get("url") for r in cve.get("references", []) if r.get("url")),
            published=_norm_date(cve.get("published")),
            severity=_sev_from_cvss(base),
            tags=("nvd",),
        ))
    return out


def parse_mitre_attack(raw: dict) -> list[IntelRecord]:
    out = []
    for obj in raw.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        ext_id = None
        url = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ext_id = ref["external_id"]
                url = ref.get("url")
                break
        if not ext_id:
            continue
        out.append(IntelRecord(
            source="mitre-attack", kind=KIND_TECHNIQUE, ident=ext_id,
            title=obj.get("name", ""),
            mitre=(ext_id,),
            refs=tuple(u for u in [url] if u),
            tags=("subtechnique",) if obj.get("x_mitre_is_subtechnique") else ("technique",),
        ))
    return out


def parse_abusech_urlhaus(raw: dict) -> list[IntelRecord]:
    out = []
    for u in raw.get("urls", []):
        url = u.get("url", "")
        if not url:
            continue
        out.append(IntelRecord(
            source="abusech-urlhaus", kind=KIND_URL, ident=url,
            title=u.get("threat", "malicious url"),
            refs=tuple(r for r in [u.get("urlhaus_reference")] if r),
            published=_norm_date(u.get("date_added")),
            severity=4,
            tags=tuple(["abuse"] + [t for t in (u.get("tags") or [])]),
            extra={"host": u.get("host"), "status": u.get("url_status")},
        ))
    return out


def parse_greynoise(raw: dict) -> list[IntelRecord]:
    out = []
    for d in raw.get("data", []):
        ip = d.get("ip", "")
        if not ip:
            continue
        classification = str(d.get("classification", "")).lower()
        sev = 4 if classification == "malicious" else (2 if classification == "benign" else 3)
        out.append(IntelRecord(
            source="greynoise", kind=KIND_IP, ident=ip,
            title=f"GreyNoise: {classification or 'unknown'}",
            published=_norm_date(d.get("last_seen")),
            severity=sev,
            tags=tuple(["greynoise", classification] + [t for t in (d.get("tags") or [])] if classification else ["greynoise"]),
        ))
    return out


# ------------------------------- adaptadores -------------------------------

class Feed:
    """Um feed: nome, URL pública (allowlist), parser e fixture."""

    def __init__(self, name: str, url: str, fixture: str, parser: Callable[[dict], list[IntelRecord]],
                 needs_api_key_env: str | None = None):
        self.name = name
        self.url = url
        self.fixture = fixture
        self.parser = parser
        self.needs_api_key_env = needs_api_key_env

    def _read_fixture(self) -> dict:
        with open(FIXTURES_DIR / self.fixture, encoding="utf-8") as fh:
            return json.load(fh)

    def _fetch_live(self) -> dict:
        # Import tardio: o modo offline (padrão e dos testes) não depende de rede.
        import urllib.request
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if self.needs_api_key_env:
            key = os.environ.get(self.needs_api_key_env, "").strip()
            if not key:
                raise FeedSkipped(f"{self.name}: sem {self.needs_api_key_env} no ambiente; pulando feed ao vivo.")
            headers["key"] = key
        req = urllib.request.Request(self.url, headers=headers, method="GET")  # noqa: S310 (URL é da allowlist fixa)
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:  # noqa: S310
            return json.loads(resp.read().decode("utf-8"))

    def load(self, live: bool = False) -> list[IntelRecord]:
        raw = self._fetch_live() if live else self._read_fixture()
        records = self.parser(raw)
        valid, errors = [], []
        for r in records:
            errs = r.validate()
            (valid if not errs else errors).append((r, errs))
        if errors:
            # Um registro inválido não derruba o feed inteiro: descarta e segue (fail-open de ingestão).
            pass
        return [r for r, _ in valid]


class FeedSkipped(Exception):
    """O feed ao vivo foi pulado por falta de pré-requisito (ex.: API key)."""


# Allowlist fixa de feeds. Alterar aqui é a ÚNICA forma de mudar de onde se lê.
FEEDS: dict[str, Feed] = {
    "cisa-kev": Feed(
        "cisa-kev",
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "cisa-kev.json", parse_cisa_kev),
    "nvd": Feed(
        "nvd",
        "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=200",
        "nvd.json", parse_nvd),
    "mitre-attack": Feed(
        "mitre-attack",
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
        "mitre-attack.json", parse_mitre_attack),
    "abusech-urlhaus": Feed(
        "abusech-urlhaus",
        "https://urlhaus.abuse.ch/downloads/json_recent/",
        "abusech-urlhaus.json", parse_abusech_urlhaus),
    "greynoise": Feed(
        "greynoise",
        "https://api.greynoise.io/v2/experimental/gnql?query=classification:malicious",
        "greynoise.json", parse_greynoise, needs_api_key_env=GREYNOISE_API_KEY_ENV),
}


def load_all(feed_names=None, live: bool = False) -> tuple[list[IntelRecord], list[str]]:
    """Carrega os feeds pedidos (ou todos). Retorna (registros, avisos). Feeds pulados viram aviso, não erro."""
    names = feed_names or list(FEEDS.keys())
    records: list[IntelRecord] = []
    warnings: list[str] = []
    for name in names:
        feed = FEEDS.get(name)
        if feed is None:
            warnings.append(f"feed desconhecido ignorado: {name!r}")
            continue
        try:
            records.extend(feed.load(live=live))
        except FeedSkipped as skip:
            warnings.append(str(skip))
        except Exception as ex:  # noqa: BLE001 — um feed que falha não derruba os outros.
            warnings.append(f"{name}: falha ao carregar ({type(ex).__name__}: {ex}); feed ignorado.")
    return records, warnings
