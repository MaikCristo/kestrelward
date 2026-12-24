"""
KestrelWard.Posture — modelo normalizado de postura de nuvem (Etapa 17).

Um analisador de CONFORMIDADE **offline, read-only e opt-in**: o operador exporta a configuração da SUA infraestrutura
autorizada (um *snapshot* JSON) e este modelo a normaliza para um formato único, independente de provedor. As checagens
(`posture_checks`) rodam sobre esse formato. Nada toca a rede, nenhuma credencial é lida, nenhum alvo é sondado — é a
antítese do `KestrelWard.Adversary`. KestrelWard **não corrige** postura de nuvem; aponta e recomenda (CSPM é IaC/nuvem,
não borda).

Honestidade: isto não substitui um CSPM completo (Prowler, ScoutSuite, Defender for Cloud). É uma checagem focada nos
poucos itens que mais impactam a superfície que o KestrelWard protege: TLS na borda, buckets/DB sem exposição pública e
o opt-in da própria camada KestrelWard.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# Severidades (ordenáveis por gravidade).
CRITICAL = "critical"
HIGH = "high"
MEDIUM = "medium"
LOW = "low"
INFO = "info"

_SEVERITY_ORDER = {CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0}


def severity_rank(severity: str) -> int:
    """Peso numérico da severidade (maior = mais grave); desconhecida vale 0."""
    return _SEVERITY_ORDER.get(severity, 0)


@dataclass(frozen=True)
class Finding:
    """Um achado de postura: o quê, onde, quão grave e o que fazer."""

    rule_id: str
    severity: str
    provider: str
    resource: str
    title: str
    detail: str
    recommendation: str


@dataclass
class TlsEndpoint:
    """Um ponto de entrada HTTP(S): load balancer, Front Door, zona Cloudflare, server nginx."""

    name: str
    https_enforced: bool = False          # redireciona/força HTTPS (sem texto-claro aceito)
    min_tls_version: str | None = None    # "1.0" | "1.1" | "1.2" | "1.3" | None (desconhecido)
    hsts: bool = False


@dataclass
class StorageBucket:
    """Um bucket/objeto de armazenamento (S3, GCS, Azure Blob)."""

    name: str
    public_access_blocked: bool = False   # bloqueio de acesso público no nível da conta/bucket
    public_read: bool = False
    public_write: bool = False


@dataclass
class Database:
    """Uma instância de banco gerenciado (RDS, Cloud SQL, Azure SQL)."""

    name: str
    public_ingress: bool = False          # acessível pela internet (IP público / flag "publicly accessible")
    tls_required: bool = False
    open_cidrs: tuple[str, ...] = ()       # CIDRs de ingresso autorizados (ex.: "0.0.0.0/0" = aberto)


@dataclass
class AppEdge:
    """A borda da aplicação onde o KestrelWard é (ou deveria ser) montado."""

    name: str
    kestrelward_enabled: bool = False
    #: opt-ins monitor-only recomendados nesta etapa (nome -> ligado?).
    monitor_only_optins: dict[str, bool] = field(default_factory=dict)


@dataclass
class PostureSnapshot:
    """Snapshot normalizado e independente de provedor."""

    provider: str = "normalized"
    environment: str = ""
    tls_endpoints: list[TlsEndpoint] = field(default_factory=list)
    buckets: list[StorageBucket] = field(default_factory=list)
    databases: list[Database] = field(default_factory=list)
    edges: list[AppEdge] = field(default_factory=list)

    def merge(self, other: "PostureSnapshot") -> "PostureSnapshot":
        """Une dois snapshots (útil para avaliar várias nuvens de uma vez — a regra multi-nuvem do projeto)."""
        return PostureSnapshot(
            provider="multi" if self.provider != other.provider else self.provider,
            environment=self.environment or other.environment,
            tls_endpoints=self.tls_endpoints + other.tls_endpoints,
            buckets=self.buckets + other.buckets,
            databases=self.databases + other.databases,
            edges=self.edges + other.edges,
        )
