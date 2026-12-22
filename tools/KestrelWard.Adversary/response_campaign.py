"""
KestrelWard.Adversary: campanha de prova do motor de resposta graduada (Etapa 9).

A técnica `response_campaign` envia, do mesmo ator, uma sequência curta de payloads INERTES de famílias de alta
severidade (SQLi, CMDi, traversal, SSRF, SSTI, Log4Shell, desserialização, XXE), seguida de uma requisição
LIMPA à rota protegida. O que se mede no OCSF do defensor (`response_proof.py`):

  - em qual sonda a primeira requisição foi bloqueada e em qual o ator foi contido;
  - o tempo até a contenção;
  - se alguma requisição do ator contido ainda chegou ao backend (vazamento = falha);
  - quantos alertas de alta fidelidade foram gerados (deduplicação: poucos, não um por requisição).

A técnica complementar `xff_spoof` adiciona `X-Forwarded-For: <ip-isca>` às sondas, tentando fazer o defensor
atribuir o ataque (e a contenção) a um terceiro. O defensor correto IGNORA o cabeçalho, a menos que esteja atrás
de um proxy declarado. Por segurança, o IP isca só pode pertencer às faixas de DOCUMENTAÇÃO da RFC 5737
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24): o teste nunca incrimina um IP real.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable

from signature_corpus import SignatureProbe

CAMPAIGN_PROBE_PREFIX = "rc-"
FOLLOWUP_PROBE_ID = "rc-followup-clean"
DEFAULT_DECOY_IP = "192.0.2.123"

# Ordem da campanha: alta severidade primeiro (é o que um atacante automatizado faz ao achar um parâmetro).
CAMPAIGN_FAMILIES: tuple[str, ...] = (
    "KW-SIG-SQLI",
    "KW-SIG-CMDI",
    "KW-SIG-TRAVERSAL",
    "KW-SIG-SSRF",
    "KW-SIG-SSTI",
    "KW-SIG-JNDI",
    "KW-SIG-DESER",
    "KW-SIG-XXE",
)

_DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def build_campaign(corpus: Iterable[SignatureProbe], families: Iterable[str] = CAMPAIGN_FAMILIES) -> tuple[SignatureProbe, ...]:
    """Escolhe a primeira sonda de cada família, na ordem dada, com id prefixado `rc-` (correlação própria)."""
    by_family: dict[str, SignatureProbe] = {}
    for probe in corpus:
        by_family.setdefault(probe.family, probe)

    campaign: list[SignatureProbe] = []
    for family in families:
        probe = by_family.get(family)
        if probe is None:
            continue
        campaign.append(
            SignatureProbe(
                probe_id=CAMPAIGN_PROBE_PREFIX + probe.probe_id,
                family=probe.family,
                path=probe.path,
                user_agent=probe.user_agent,
            )
        )
    if not campaign:
        raise ValueError("corpus não tem nenhuma família da campanha de resposta")
    return tuple(campaign)


def validate_decoy_ip(value: str) -> str:
    """Aceita só IPs das faixas de documentação (RFC 5737 / RFC 3849). Levanta ValueError caso contrário."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError(f"IP isca inválido: {value!r}") from exc
    if not any(ip in net for net in _DOCUMENTATION_NETWORKS):
        raise ValueError(
            f"IP isca {ip} recusado: use só faixas de documentação (192.0.2.0/24, 198.51.100.0/24, "
            "203.0.113.0/24, 2001:db8::/32) para nunca atribuir o ataque a um IP real."
        )
    return str(ip)
