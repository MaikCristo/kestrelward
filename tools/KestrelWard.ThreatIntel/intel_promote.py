"""Portão de aprovação humana para promover uma proposta a regra viva (Etapa 13).

Nada vindo da web se aplica sozinho. Há DUAS camadas de controle:

1. **No motor (Core):** o `SignatureCatalog` recusa carregar qualquer família com `status: proposed`. Enquanto o
   campo estiver lá, a regra é inerte, não importa onde o arquivo esteja.

2. **Na promoção (aqui):** promover = remover/alterar o `status` e mover o arquivo para o catálogo. Esse ato exige um
   **token de aprovação assinado (Ed25519)** por um aprovador humano, amarrado ao HASH do arquivo proposto. Assim o
   host do agente não consegue aprovar a si mesmo (mesma separação de privilégio da Etapa 11), e um token não serve
   para outro arquivo.

O caminho comum é ainda o PR: o humano revisa o diff e faz o merge. Este comando existe para ambientes que querem a
promoção automatizada DEPOIS da assinatura humana — nunca antes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import ed25519_pure

APPROVER_KEY_ENV = "KW_INTEL_APPROVER_SEED"  # seed do aprovador, só em ambiente (nunca em config/arquivo versionado)


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def approval_message(proposal_hash: str, family: str) -> bytes:
    """Mensagem canônica assinada: amarra a aprovação a ESTE arquivo e ESTA família."""
    return f"kestrelward-intel-approve|{family}|{proposal_hash}".encode("utf-8")


def issue_approval(proposal_path: Path, family: str, approver_seed: bytes) -> dict:
    h = file_hash(proposal_path)
    sig = ed25519_pure.sign(approval_message(h, family), approver_seed)
    pub = ed25519_pure.derive_public_key(approver_seed)
    return {
        "family": family,
        "proposal_sha256": h,
        "signature": sig.hex(),
        "approver_public_key": pub.hex(),
    }


def verify_approval(proposal_path: Path, family: str, approval: dict, trusted_public_key: bytes) -> list[str]:
    """Retorna problemas (vazio = aprovação válida para este arquivo)."""
    problems: list[str] = []
    h = file_hash(proposal_path)
    if approval.get("proposal_sha256") != h:
        problems.append("hash do arquivo não confere com o da aprovação (o arquivo mudou após assinar?)")
    if approval.get("family") != family:
        problems.append(f"família da aprovação ({approval.get('family')}) difere da do arquivo ({family})")
    try:
        sig = bytes.fromhex(approval["signature"])
    except (KeyError, ValueError):
        return problems + ["assinatura ausente ou malformada"]
    if not ed25519_pure.verify(approval_message(h, family), sig, trusted_public_key):
        problems.append("assinatura Ed25519 inválida para a chave de aprovador confiável")
    return problems


def _read_family(path: Path) -> str | None:
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s.startswith("family:"):
            return s.split(":", 1)[1].strip()
    return None


def promote(proposal_path: Path, out_path: Path) -> None:
    """Escreve a versão aprovada: troca 'status: proposed' por 'status: approved'."""
    text = proposal_path.read_text(encoding="utf-8")
    lines = []
    replaced = False
    for line in text.splitlines():
        if line.strip().startswith("status:") and not replaced:
            lines.append("status: approved")
            replaced = True
        elif "NÃO aprovada" in line or "Um humano revisa" in line or "muda 'status'" in line:
            # Remove o aviso de proposta: após a assinatura humana, o arquivo está aprovado.
            continue
        else:
            lines.append(line)
    if not replaced:
        lines.insert(0, "status: approved")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ------------------------------- CLI -------------------------------

def _cmd_approve(args: argparse.Namespace) -> int:
    import os
    seed_hex = os.environ.get(APPROVER_KEY_ENV, "").strip()
    if not seed_hex:
        print(f"erro: defina {APPROVER_KEY_ENV} (seed hex do aprovador) no ambiente.", file=sys.stderr)
        return 2
    seed = bytes.fromhex(seed_hex)
    path = Path(args.proposal)
    family = _read_family(path) or "KW-SIG-INTEL"
    approval = issue_approval(path, family, seed)
    Path(args.out).write_text(json.dumps(approval, indent=2), encoding="utf-8")
    print(f"aprovação emitida para {family} ({approval['proposal_sha256'][:12]}…) -> {args.out}")
    return 0


def _cmd_promote(args: argparse.Namespace) -> int:
    path = Path(args.proposal)
    family = _read_family(path) or "KW-SIG-INTEL"
    approval = json.loads(Path(args.approval).read_text(encoding="utf-8"))
    trusted = bytes.fromhex(args.approver_pubkey)
    problems = verify_approval(path, family, approval, trusted)
    if problems:
        print("promoção RECUSADA:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    promote(path, Path(args.out))
    print(f"promovido (aprovação humana verificada): {args.out}")
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    seed = ed25519_pure.generate_seed()
    pub = ed25519_pure.derive_public_key(seed)
    print("# Guarde a seed em segredo (variável de ambiente), NUNCA versione:")
    print(f"{APPROVER_KEY_ENV}={seed.hex()}")
    print(f"# Chave pública (pode versionar / passar a --approver-pubkey):\n{pub.hex()}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Portão de aprovação humana de propostas de threat-intel.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="Gera par de chaves de aprovador.")
    k.set_defaults(func=_cmd_keygen)

    a = sub.add_parser("approve", help="Aprovador humano assina uma proposta.")
    a.add_argument("--proposal", required=True)
    a.add_argument("--out", required=True)
    a.set_defaults(func=_cmd_approve)

    p = sub.add_parser("promote", help="Promove uma proposta aprovada a regra viva (verifica a assinatura).")
    p.add_argument("--proposal", required=True)
    p.add_argument("--approval", required=True)
    p.add_argument("--approver-pubkey", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=_cmd_promote)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
