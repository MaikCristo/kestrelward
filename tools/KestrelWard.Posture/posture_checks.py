"""
KestrelWard.Posture — regras de conformidade (Etapa 17).

Funções puras sobre o `PostureSnapshot` normalizado. Cada uma devolve `list[Finding]`. Nada de I/O aqui: fácil de
testar e sem efeitos colaterais. As regras cobrem o que mais impacta a superfície que o KestrelWard protege:

  - TLS na borda  : HTTPS forçado, versão mínima >= 1.2, HSTS recomendado.
  - Buckets       : sem leitura/escrita pública; bloqueio de acesso público ativo.
  - Banco de dados: sem ingresso público / `0.0.0.0/0`; TLS exigido.
  - Opt-in da borda KestrelWard: montado? opt-ins monitor-only recomendados ligados? (apenas aviso).
"""

from __future__ import annotations

import ipaddress

from posture_model import (
    HIGH,
    INFO,
    LOW,
    MEDIUM,
    AppEdge,
    Database,
    Finding,
    PostureSnapshot,
    StorageBucket,
    TlsEndpoint,
    severity_rank,
)

#: Opt-ins monitor-only que a Etapa 17 recomenda habilitar (todos só observam/alertam, nunca bloqueiam sozinhos).
RECOMMENDED_OPTINS: tuple[str, ...] = (
    "BodyInspectionEnabled",
    "ResponseInspectionEnabled",
    "UploadInspectionEnabled",
    "CsrfDetectionEnabled",
)

_TLS_RANK = {"1.0": 10, "1.1": 11, "1.2": 12, "1.3": 13}
_MIN_ACCEPTABLE_TLS = _TLS_RANK["1.2"]


def _is_open_cidr(cidr: str) -> bool:
    """True se o CIDR expõe o recurso à internet inteira (ou quase)."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if net.version != 4:
        return net.prefixlen == 0
    # /0 é a internet toda; prefixos muito curtos (<= /2) também são exposição ampla indefensável para um DB.
    return net.prefixlen <= 2


def check_tls(snapshot: PostureSnapshot) -> list[Finding]:
    findings: list[Finding] = []
    for ep in snapshot.tls_endpoints:
        if not ep.https_enforced:
            findings.append(Finding(
                rule_id="KW-POSTURE-TLS-PLAINTEXT", severity=HIGH, provider=snapshot.provider, resource=ep.name,
                title="HTTPS não é forçado na borda",
                detail="O endpoint aceita texto-claro (HTTP) ou não redireciona para HTTPS.",
                recommendation="Forçar HTTPS (redirect 301 http->https) e desabilitar listeners de texto-claro."))
        rank = _TLS_RANK.get(ep.min_tls_version or "")
        if rank is None:
            findings.append(Finding(
                rule_id="KW-POSTURE-TLS-VERSION-UNKNOWN", severity=LOW, provider=snapshot.provider, resource=ep.name,
                title="Versão mínima de TLS desconhecida",
                detail="O snapshot não declara a versão mínima de TLS do endpoint.",
                recommendation="Fixar explicitamente a versão mínima de TLS em 1.2 ou superior."))
        elif rank < _MIN_ACCEPTABLE_TLS:
            findings.append(Finding(
                rule_id="KW-POSTURE-TLS-WEAK-VERSION", severity=HIGH, provider=snapshot.provider, resource=ep.name,
                title=f"Versão mínima de TLS fraca ({ep.min_tls_version})",
                detail="TLS 1.0/1.1 estão obsoletos e vulneráveis.",
                recommendation="Elevar a versão mínima de TLS para 1.2 (preferir 1.3)."))
        if ep.https_enforced and not ep.hsts:
            findings.append(Finding(
                rule_id="KW-POSTURE-TLS-NO-HSTS", severity=LOW, provider=snapshot.provider, resource=ep.name,
                title="HSTS ausente",
                detail="Sem HSTS, o primeiro acesso ainda pode ocorrer em texto-claro.",
                recommendation="Habilitar HSTS (Strict-Transport-Security) com max-age adequado."))
    return findings


def check_buckets(snapshot: PostureSnapshot) -> list[Finding]:
    findings: list[Finding] = []
    for b in snapshot.buckets:
        if b.public_write:
            findings.append(Finding(
                rule_id="KW-POSTURE-BUCKET-PUBLIC-WRITE", severity=HIGH, provider=snapshot.provider, resource=b.name,
                title="Bucket com ESCRITA pública",
                detail="Qualquer um pode gravar/sobrescrever objetos — risco de defacement e malware.",
                recommendation="Remover permissões de escrita pública imediatamente."))
        if b.public_read:
            findings.append(Finding(
                rule_id="KW-POSTURE-BUCKET-PUBLIC-READ", severity=HIGH, provider=snapshot.provider, resource=b.name,
                title="Bucket com LEITURA pública",
                detail="Objetos expostos à internet — risco de vazamento de dados.",
                recommendation="Tornar o bucket privado; servir conteúdo público via CDN com origem privada."))
        if not b.public_access_blocked and not (b.public_read or b.public_write):
            findings.append(Finding(
                rule_id="KW-POSTURE-BUCKET-NO-PUBLIC-BLOCK", severity=MEDIUM, provider=snapshot.provider,
                resource=b.name,
                title="Bloqueio de acesso público desligado",
                detail="Sem o bloqueio de conta/bucket, uma ACL errada futura exporia o bucket sem aviso.",
                recommendation="Ativar o bloqueio de acesso público (defesa em profundidade)."))
    return findings


def check_databases(snapshot: PostureSnapshot) -> list[Finding]:
    findings: list[Finding] = []
    for db in snapshot.databases:
        open_cidrs = [c for c in db.open_cidrs if _is_open_cidr(c)]
        if db.public_ingress or open_cidrs:
            findings.append(Finding(
                rule_id="KW-POSTURE-DB-PUBLIC-INGRESS", severity=HIGH, provider=snapshot.provider, resource=db.name,
                title="Banco de dados exposto à internet",
                detail=("Ingresso público habilitado" if db.public_ingress
                        else f"CIDR de ingresso aberto: {', '.join(open_cidrs)}"),
                recommendation="Remover IP público / restringir ingresso a sub-redes privadas ou VPN."))
        if not db.tls_required:
            findings.append(Finding(
                rule_id="KW-POSTURE-DB-NO-TLS", severity=HIGH, provider=snapshot.provider, resource=db.name,
                title="Banco de dados sem TLS obrigatório",
                detail="Conexões podem trafegar credenciais e dados em texto-claro.",
                recommendation="Exigir TLS/SSL em todas as conexões do banco."))
    return findings


def check_kestrelward_optin(snapshot: PostureSnapshot) -> list[Finding]:
    findings: list[Finding] = []
    for edge in snapshot.edges:
        if not edge.kestrelward_enabled:
            findings.append(Finding(
                rule_id="KW-POSTURE-EDGE-DISABLED", severity=MEDIUM, provider=snapshot.provider, resource=edge.name,
                title="Camada KestrelWard não está montada nesta borda",
                detail="Sem o middleware, não há dedução/telemetria de deception nesta superfície.",
                recommendation="Montar o CanaryTrapMiddleware na pipeline desta borda."))
            continue
        for optin in RECOMMENDED_OPTINS:
            if not edge.monitor_only_optins.get(optin, False):
                findings.append(Finding(
                    rule_id="KW-POSTURE-OPTIN-OFF", severity=INFO, provider=snapshot.provider, resource=edge.name,
                    title=f"Opt-in monitor-only desligado: {optin}",
                    detail="Recurso da Etapa 17 que só observa/alerta (nunca bloqueia sozinho) e está desligado.",
                    recommendation=f"Avaliar habilitar {optin} em modo monitor para ganhar visibilidade."))
    return findings


def run_all(snapshot: PostureSnapshot) -> list[Finding]:
    """Roda todas as checagens e devolve os achados ordenados da maior gravidade para a menor."""
    findings = (
        check_tls(snapshot)
        + check_buckets(snapshot)
        + check_databases(snapshot)
        + check_kestrelward_optin(snapshot)
    )
    findings.sort(key=lambda f: severity_rank(f.severity), reverse=True)
    return findings
