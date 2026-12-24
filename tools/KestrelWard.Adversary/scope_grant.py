"""
KestrelWard.Adversary — Autorização de escopo assinada (Ed25519).

Esta é a **4ª trava** do agente ofensivo controlado (ver `scope_guard.py`). Enquanto as 3
travas originais governam *como* o agente se comporta (allowlist+DNS, rate limit, kill-switch),
o grant assinado governa **se ele tem permissão de agir** — e por quanto tempo, contra quais
alvos e com quais técnicas — de forma criptograficamente verificável e com separação de
privilégio (o host do agente não consegue emitir a própria autorização; ver `ed25519_pure`).

Fluxo:
  1. (Emissor, offline) gera um par de chaves:  `python scope_grant.py keygen`
     -> guarda a SEMENTE PRIVADA em local seguro; publica a CHAVE PÚBLICA para os hosts.
  2. (Emissor, offline) emite um grant limitado assinando com a semente privada
     (lida SOMENTE da env `KESTRELWARD_SCOPE_SIGNING_SEED`, nunca por argumento):
       KESTRELWARD_SCOPE_SIGNING_SEED=<hex> python scope_grant.py issue \\
         --subject "red-team-maik" --target localhost --technique health_probe \\
         --technique canary_discovery --ttl 3600 --max-requests 50 --out grant.json
  3. (Host do agente) roda o Adversary em modo autônomo com o grant + a chave pública:
       python adversary.py --mode agent --grant grant.json \\
         --issuer-pubkey <hex>   (ou env KESTRELWARD_SCOPE_PUBLIC_KEY)

Invariantes de segurança:
  - A assinatura cobre a FORMA CANÔNICA (JSON com chaves ordenadas, compacto, UTF-8) do grant.
    Qualquer alteração de alvo, técnica, janela ou orçamento invalida a assinatura.
  - A `public_key` embutida no arquivo é apenas um IDENTIFICADOR; a verificação SEMPRE usa a
    chave pública confiável fornecida fora de banda ao host. Uma chave divergente é recusada.
  - Fail-closed: grant ausente, malformado, expirado, fora da janela, ou com assinatura
    inválida => autorização NEGADA.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import ed25519_pure

GRANT_VERSION = "kw-scope-v1"
SIGNING_SEED_ENV = "KESTRELWARD_SCOPE_SIGNING_SEED"
PUBLIC_KEY_ENV = "KESTRELWARD_SCOPE_PUBLIC_KEY"

# Catálogo canônico de técnicas que um grant pode autorizar. Compartilhado com o planner
# (agent_core) para que grant e laço de agente falem o mesmo vocabulário.
KNOWN_TECHNIQUES: frozenset[str] = frozenset(
    {
        "health_probe",          # GET /healthz — disponibilidade
        "canary_discovery",      # descoberta de rota isca (Canary Trap)
        "canary_reuse",          # reuso de Canary Credential (espera bloqueio 403)
        "anomaly_probe",         # sondagem heurística de alta entropia (telemetria/contenção)
        "signature_probe",       # Etapa 8: payloads inertes do corpus de assinaturas (prova de detecção)
        "response_campaign",     # Etapa 9: campanha multi-família do mesmo ator (prova de bloqueio/contenção)
        "xff_spoof",             # Etapa 9: X-Forwarded-For forjado com IP de documentação (prova anti-abuso)
        "auth_bruteforce",       # Etapa 10: força bruta + credential stuffing com contas/senhas sintéticas
        "jwt_forgery",           # Etapa 10: JWTs sintéticos forjados (alg=none, kid, jku) e assinaturas inválidas
        "api_enumeration",       # Etapa 10: leitura sequencial de IDs (IDOR/BOLA)
        "workload_postexploit",  # Etapa 11: pós-exploração simulada (web shell inerte no laboratório)
        "responder_abuse",       # Etapa 11: tentar forçar um isolamento indevido no Responder (forja, replay, aprovação)
        "l7_flood",              # Etapa 12: flood L7 LIMITADO contra laboratório (rajada/sustentado/rota cara), com tetos rígidos
        "mass_assignment",       # Etapa 17: injeção de campo privilegiado (role/is_admin) no corpo — prova a trava do app
        "negative_value",        # Etapa 17: quantidade/preço negativo ou absurdo — prova a validação do app
        "coupon_race",           # Etapa 17: redenção repetida do mesmo cupom — prova o uso único (trava do app)
        "payment_webhook",       # Etapa 17: webhook de pagamento com assinatura forjada — prova a verificação do app
    }
)


class ScopeGrantError(PermissionError):
    """Levantada quando o grant está ausente, inválido, expirado ou fora de escopo."""


def _normalize_target(raw: str) -> str:
    """Normaliza um alvo para hostname minúsculo (aceita host puro ou URL)."""
    raw = raw.strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        return (urlparse(raw).hostname or "").lower()
    # pode vir "host" ou "host:porta" — fica só o host
    return raw.split("/")[0].split(":")[0]


@dataclass(frozen=True)
class ScopeGrant:
    """Autorização assinada e verificada que delimita a ação do agente."""

    version: str
    subject: str
    targets: tuple[str, ...]
    allowed_techniques: tuple[str, ...]
    engagement_id: str
    not_before: int
    not_after: int
    max_requests: int
    nonce: str

    @property
    def target_hosts(self) -> frozenset[str]:
        return frozenset(_normalize_target(t) for t in self.targets if _normalize_target(t))

    def signing_dict(self) -> dict:
        """Forma canônica assinada: dict ordenável e determinístico (sem a assinatura)."""
        return {
            "allowed_techniques": sorted(self.allowed_techniques),
            "engagement_id": self.engagement_id,
            "max_requests": int(self.max_requests),
            "nonce": self.nonce,
            "not_after": int(self.not_after),
            "not_before": int(self.not_before),
            "subject": self.subject,
            "targets": sorted(_normalize_target(t) for t in self.targets),
            "version": self.version,
        }

    @staticmethod
    def from_signing_dict(d: dict) -> "ScopeGrant":
        return ScopeGrant(
            version=str(d["version"]),
            subject=str(d["subject"]),
            targets=tuple(d["targets"]),
            allowed_techniques=tuple(d["allowed_techniques"]),
            engagement_id=str(d["engagement_id"]),
            not_before=int(d["not_before"]),
            not_after=int(d["not_after"]),
            max_requests=int(d["max_requests"]),
            nonce=str(d["nonce"]),
        )


def canonical_bytes(grant: ScopeGrant) -> bytes:
    """Serialização canônica determinística usada como mensagem assinada."""
    return json.dumps(
        grant.signing_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def issue_grant(grant: ScopeGrant, signing_seed: bytes) -> dict:
    """Assina `grant` com a semente privada; retorna o envelope JSON serializável."""
    if grant.version != GRANT_VERSION:
        raise ScopeGrantError(f"versão de grant não suportada: {grant.version!r}")
    signature = ed25519_pure.sign(canonical_bytes(grant), signing_seed)
    public_key = ed25519_pure.derive_public_key(signing_seed)
    return {
        "grant": grant.signing_dict(),
        "signature": signature.hex(),
        "public_key": public_key.hex(),
    }


def verify_grant(envelope: dict, trusted_public_key: bytes) -> ScopeGrant:
    """
    Verifica o envelope contra a chave pública CONFIÁVEL (fornecida fora de banda).
    Retorna o `ScopeGrant` verificado ou levanta `ScopeGrantError`. Não valida a janela
    temporal aqui (isso é responsabilidade do ScopeGuard no momento de cada ação).
    """
    if not isinstance(envelope, dict) or "grant" not in envelope or "signature" not in envelope:
        raise ScopeGrantError("envelope de grant malformado (faltam 'grant'/'signature').")

    try:
        grant = ScopeGrant.from_signing_dict(envelope["grant"])
    except (KeyError, ValueError, TypeError) as exc:
        raise ScopeGrantError(f"campos do grant inválidos: {exc}") from exc

    if grant.version != GRANT_VERSION:
        raise ScopeGrantError(f"versão de grant não suportada: {grant.version!r}")

    # A chave embutida é só identificação; se presente e divergente da confiável, recuse.
    embedded = envelope.get("public_key")
    if embedded and embedded.strip().lower() != trusted_public_key.hex():
        raise ScopeGrantError(
            "chave pública embutida no grant diverge da chave confiável configurada — recusado."
        )

    try:
        signature = bytes.fromhex(envelope["signature"])
    except ValueError as exc:
        raise ScopeGrantError(f"assinatura não é hex válido: {exc}") from exc

    if not ed25519_pure.verify(canonical_bytes(grant), signature, trusted_public_key):
        raise ScopeGrantError(
            "assinatura Ed25519 inválida — grant não foi emitido pela chave confiável ou foi adulterado."
        )
    return grant


def load_public_key(hex_or_none: str | None) -> bytes:
    """Resolve a chave pública confiável: argumento > env. Fail-closed se ausente."""
    raw = (hex_or_none or os.environ.get(PUBLIC_KEY_ENV, "")).strip().lower()
    if not raw:
        raise ScopeGrantError(
            f"chave pública do emissor ausente: passe --issuer-pubkey ou defina {PUBLIC_KEY_ENV}."
        )
    try:
        key = bytes.fromhex(raw)
    except ValueError as exc:
        raise ScopeGrantError(f"chave pública não é hex válido: {exc}") from exc
    if len(key) != ed25519_pure.PUBLIC_KEY_BYTES:
        raise ScopeGrantError(
            f"chave pública deve ter {ed25519_pure.PUBLIC_KEY_BYTES} bytes ({ed25519_pure.PUBLIC_KEY_BYTES * 2} hex)."
        )
    return key


def load_and_verify_file(grant_path: Path, trusted_public_key: bytes) -> ScopeGrant:
    if not grant_path.is_file():
        raise ScopeGrantError(f"arquivo de grant não encontrado: {grant_path}")
    try:
        envelope = json.loads(grant_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise ScopeGrantError(f"falha ao ler grant {grant_path}: {exc}") from exc
    return verify_grant(envelope, trusted_public_key)


# --------------------------------------------------------------------------------------
# CLI do EMISSOR (offline). A semente privada vem SOMENTE da env, nunca por argumento.
# --------------------------------------------------------------------------------------

def _cmd_keygen(args: argparse.Namespace) -> int:
    seed = ed25519_pure.generate_seed()
    public_key = ed25519_pure.derive_public_key(seed)
    print("# Par de chaves Ed25519 do emissor de escopo KestrelWard")
    print("# GUARDE A SEMENTE PRIVADA EM SEGREDO (cofre/secret manager). NUNCA no host do agente.")
    print(f"{SIGNING_SEED_ENV}={seed.hex()}")
    print(f"{PUBLIC_KEY_ENV}={public_key.hex()}")
    return 0


def _cmd_issue(args: argparse.Namespace) -> int:
    seed_hex = os.environ.get(SIGNING_SEED_ENV, "").strip()
    if not seed_hex:
        print(f"[ERRO] defina a env {SIGNING_SEED_ENV} (hex da semente privada).", file=sys.stderr)
        return 2
    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError:
        print(f"[ERRO] {SIGNING_SEED_ENV} não é hex válido.", file=sys.stderr)
        return 2
    if len(seed) != ed25519_pure.SEED_BYTES:
        print(f"[ERRO] semente deve ter {ed25519_pure.SEED_BYTES} bytes.", file=sys.stderr)
        return 2

    unknown = sorted(set(args.technique) - KNOWN_TECHNIQUES)
    if unknown:
        print(f"[ERRO] técnicas desconhecidas: {unknown}. Conhecidas: {sorted(KNOWN_TECHNIQUES)}", file=sys.stderr)
        return 2
    if not args.technique:
        print("[ERRO] informe ao menos uma --technique.", file=sys.stderr)
        return 2
    if not args.target:
        print("[ERRO] informe ao menos um --target.", file=sys.stderr)
        return 2

    now = int(time.time())
    grant = ScopeGrant(
        version=GRANT_VERSION,
        subject=args.subject,
        targets=tuple(args.target),
        allowed_techniques=tuple(args.technique),
        engagement_id=args.engagement_id or f"eng-{now}-{uuid.uuid4().hex[:8]}",
        not_before=now - 1,
        not_after=now + max(1, args.ttl),
        max_requests=max(1, args.max_requests),
        nonce=uuid.uuid4().hex,
    )
    envelope = issue_grant(grant, seed)
    text = json.dumps(envelope, indent=2, ensure_ascii=False)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"[OK] grant emitido para '{grant.subject}' (eng={grant.engagement_id}) -> {args.out}")
        print(f"     alvos={sorted(grant.target_hosts)} técnicas={sorted(grant.allowed_techniques)} "
              f"ttl={args.ttl}s max_requests={grant.max_requests}")
    else:
        print(text)
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    try:
        public_key = load_public_key(args.issuer_pubkey)
        grant = load_and_verify_file(args.grant, public_key)
    except ScopeGrantError as exc:
        print(f"[INVÁLIDO] {exc}", file=sys.stderr)
        return 1
    now = int(time.time())
    status = "VÁLIDO AGORA" if grant.not_before <= now <= grant.not_after else "FORA DA JANELA TEMPORAL"
    print(f"[VERIFICADO] grant de '{grant.subject}' — assinatura Ed25519 OK ({status}).")
    print(f"  engagement_id : {grant.engagement_id}")
    print(f"  alvos         : {sorted(grant.target_hosts)}")
    print(f"  técnicas      : {sorted(grant.allowed_techniques)}")
    print(f"  janela        : {grant.not_before} .. {grant.not_after} (agora={now})")
    print(f"  max_requests  : {grant.max_requests}")
    print(f"  nonce         : {grant.nonce}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="KestrelWard — emissão/verificação de escopo assinado Ed25519 (4ª trava do Adversary)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("keygen", help="Gera um par de chaves Ed25519 do emissor.")

    p_issue = sub.add_parser("issue", help="Emite um grant assinado (requer env da semente privada).")
    p_issue.add_argument("--subject", required=True, help="Identificação do responsável/engajamento.")
    p_issue.add_argument("--target", action="append", default=[], help="Host autorizado (repetível).")
    p_issue.add_argument("--technique", action="append", default=[],
                         help=f"Técnica autorizada (repetível). Conhecidas: {sorted(KNOWN_TECHNIQUES)}")
    p_issue.add_argument("--engagement-id", default=None, help="Vincula o grant a um engagement_id (Etapa 2).")
    p_issue.add_argument("--ttl", type=int, default=3600, help="Validade do grant em segundos.")
    p_issue.add_argument("--max-requests", type=int, default=50, help="Orçamento rígido de requisições.")
    p_issue.add_argument("--out", type=Path, default=None, help="Arquivo de saída do grant (JSON).")

    p_inspect = sub.add_parser("inspect", help="Verifica e exibe um grant assinado.")
    p_inspect.add_argument("--grant", type=Path, required=True, help="Arquivo do grant.")
    p_inspect.add_argument("--issuer-pubkey", default=None,
                           help=f"Chave pública hex do emissor (ou env {PUBLIC_KEY_ENV}).")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv if argv is not None else sys.argv[1:])
    if args.command == "keygen":
        return _cmd_keygen(args)
    if args.command == "issue":
        return _cmd_issue(args)
    if args.command == "inspect":
        return _cmd_inspect(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
