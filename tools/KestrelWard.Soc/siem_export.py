"""Conectores SIEM do KestrelWard (Etapa 16): exporta OCSF para Chronicle, Splunk, Elastic e Loki.

Passamos de "SIEM-ready" (emitimos OCSF) para "SIEM-integrado" (entregamos no formato de ingestão de cada um). Cada
conector sabe **formatar** o lote de eventos no payload daquele SIEM; o **envio** (push) é OPT-IN e usa credenciais SÓ
do ambiente — nunca automático, nunca com segredo versionado. O padrão é só gerar o arquivo/stdout para o operador
revisar e mandar como preferir.

Multi-nuvem/multi-stack por princípio: Chronicle (GCP), Splunk, Elastic e Loki cobrem os destinos mais comuns; novos
destinos entram pelo mesmo contrato `SiemConnector`.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

HTTP_TIMEOUT = 30


def _epoch_seconds(evt: dict) -> float:
    t = evt.get("time")
    if isinstance(t, (int, float)):
        return float(t) / 1000.0
    iso = evt.get("time_iso")
    if isinstance(iso, str):
        try:
            return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return datetime.now(timezone.utc).timestamp()
    return datetime.now(timezone.utc).timestamp()


def _severity_name(evt: dict) -> str:
    return {1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}.get(
        int(evt.get("severity_id", 0) or 0), "Unknown")


class SiemConnector:
    name = "base"
    content_type = "application/json"
    push_env: tuple[str, ...] = ()

    def format(self, events: list[dict]) -> str:
        raise NotImplementedError

    def _missing_env(self) -> list[str]:
        return [v for v in self.push_env if not os.environ.get(v, "").strip()]

    def push(self, events: list[dict]) -> dict:
        """Envio OPT-IN. Lê credenciais do ambiente; recusa (sem efeito colateral) se faltar alguma."""
        missing = self._missing_env()
        if missing:
            return {"status": "skipped", "reason": f"defina no ambiente: {', '.join(missing)} (nada foi enviado)."}
        return self._do_push(events)

    def _do_push(self, events: list[dict]) -> dict:
        raise NotImplementedError

    @staticmethod
    def _post(url: str, headers: dict, body: str) -> dict:
        import urllib.request
        req = urllib.request.Request(url, data=body.encode("utf-8"),
                                     headers={"Content-Type": "application/json", **headers}, method="POST")
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:  # noqa: S310 (URL vem de env do operador)
            return {"status": "ok", "http_status": resp.status}


class SplunkHecConnector(SiemConnector):
    """Splunk HTTP Event Collector: NDJSON de {event, sourcetype, time}. Push: SPLUNK_HEC_URL + SPLUNK_HEC_TOKEN."""
    name = "splunk"
    push_env = ("SPLUNK_HEC_URL", "SPLUNK_HEC_TOKEN")

    def format(self, events: list[dict]) -> str:
        return "\n".join(json.dumps({
            "time": _epoch_seconds(e), "sourcetype": "kestrelward:ocsf", "source": "kestrelward",
            "event": e,
        }, ensure_ascii=False) for e in events)

    def _do_push(self, events: list[dict]) -> dict:
        url = os.environ["SPLUNK_HEC_URL"].rstrip("/") + "/services/collector/event"
        return self._post(url, {"Authorization": f"Splunk {os.environ['SPLUNK_HEC_TOKEN']}"}, self.format(events))


class ElasticBulkConnector(SiemConnector):
    """Elasticsearch _bulk: NDJSON (linha de ação + documento). Push: ELASTIC_URL + ELASTIC_API_KEY."""
    name = "elastic"
    push_env = ("ELASTIC_URL", "ELASTIC_API_KEY")

    def __init__(self, index: str = "kestrelward-ocsf"):
        self.index = index

    def _doc(self, e: dict) -> dict:
        # Enriquecimento ECS-ish leve, preservando o OCSF cru em `kestrelward`.
        fi = e.get("finding_info") or {}
        return {
            "@timestamp": e.get("time_iso"),
            "event": {"kind": "alert" if int(e.get("class_uid", 0) or 0) == 2004 else "event",
                      "severity": int(e.get("severity_id", 0) or 0), "action": e.get("action")},
            "source": {"ip": (e.get("src_endpoint") or {}).get("ip")},
            "rule": {"id": fi.get("rule_id")},
            "threat": {"technique": {"id": fi.get("mitre_attack") or fi.get("mitre_attack_id")}},
            "kestrelward": e,
        }

    def format(self, events: list[dict]) -> str:
        lines = []
        for e in events:
            lines.append(json.dumps({"index": {"_index": self.index}}))
            lines.append(json.dumps(self._doc(e), ensure_ascii=False))
        return "\n".join(lines) + ("\n" if lines else "")

    def _do_push(self, events: list[dict]) -> dict:
        url = os.environ["ELASTIC_URL"].rstrip("/") + "/_bulk"
        return self._post(url, {"Authorization": f"ApiKey {os.environ['ELASTIC_API_KEY']}",
                                "Content-Type": "application/x-ndjson"}, self.format(events))


class LokiConnector(SiemConnector):
    """Grafana Loki: {streams:[{stream:{labels}, values:[[ns, linha]]}]}. Push: LOKI_URL (+ LOKI_TENANT opcional)."""
    name = "loki"
    push_env = ("LOKI_URL",)

    def format(self, events: list[dict]) -> str:
        values = []
        for e in events:
            ns = str(int(_epoch_seconds(e) * 1_000_000_000))
            values.append([ns, json.dumps(e, ensure_ascii=False)])
        values.sort(key=lambda v: v[0])
        return json.dumps({"streams": [{"stream": {"app": "kestrelward", "format": "ocsf"}, "values": values}]},
                          ensure_ascii=False)

    def _do_push(self, events: list[dict]) -> dict:
        url = os.environ["LOKI_URL"].rstrip("/") + "/loki/api/v1/push"
        headers = {}
        tenant = os.environ.get("LOKI_TENANT", "").strip()
        if tenant:
            headers["X-Scope-OrgID"] = tenant
        return self._post(url, headers, self.format(events))


class ChronicleConnector(SiemConnector):
    """Google Chronicle (ingestão de logs não estruturados JSON). Push: CHRONICLE_URL + CHRONICLE_API_KEY."""
    name = "chronicle"
    push_env = ("CHRONICLE_URL", "CHRONICLE_API_KEY")

    def format(self, events: list[dict]) -> str:
        return json.dumps({
            "log_type": "KESTRELWARD_OCSF",
            "entries": [{"timestamp": e.get("time_iso"), "log": json.dumps(e, ensure_ascii=False)} for e in events],
        }, ensure_ascii=False)

    def _do_push(self, events: list[dict]) -> dict:
        url = os.environ["CHRONICLE_URL"].rstrip("/") + "/v2/unstructuredlogentries:batchCreate"
        return self._post(url, {"Authorization": f"Bearer {os.environ['CHRONICLE_API_KEY']}"}, self.format(events))


CONNECTORS: dict[str, type[SiemConnector]] = {
    "splunk": SplunkHecConnector,
    "elastic": ElasticBulkConnector,
    "loki": LokiConnector,
    "chronicle": ChronicleConnector,
}


def make_connector(name: str) -> SiemConnector:
    key = (name or "").strip().lower()
    if key not in CONNECTORS:
        raise ValueError(f"conector SIEM desconhecido: {name!r} (use: {', '.join(sorted(CONNECTORS))})")
    return CONNECTORS[key]()
