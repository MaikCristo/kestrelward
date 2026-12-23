"""Promoção de modelo sob aprovação humana — MLOps do KestrelWard (Etapa 14).

Promover um candidato a produção significa apontar o .onnx que o .NET carrega
(`models/kestrelward_anomaly.onnx`) para o modelo novo. Isso **nunca** acontece no retreino. Acontece aqui, e exige um
**token de aprovação assinado (Ed25519)** por um aprovador humano, amarrado ao HASH do arquivo de modelo e à versão.

Mesma separação de privilégio das Etapas 11 e 13: o host do agente não aprova a si mesmo, e um token não serve para
outro modelo (se o .onnx muda, o hash não bate). O caminho comum continua sendo o PR/revisão; este comando existe para
automatizar a troca DEPOIS da assinatura humana.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

import ed25519_pure
from model_registry import ModelRegistry

APPROVER_SEED_ENV = "KW_MODEL_APPROVER_SEED"  # seed do aprovador, só no ambiente; nunca versionada.


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def approval_message(model_sha256: str, version: int) -> bytes:
    return f"kestrelward-model-approve|v{version}|{model_sha256}".encode("utf-8")


def issue_approval(model_path: Path, version: int, seed: bytes) -> dict:
    h = file_hash(model_path)
    return {
        "version": version,
        "model_sha256": h,
        "signature": ed25519_pure.sign(approval_message(h, version), seed).hex(),
        "approver_public_key": ed25519_pure.derive_public_key(seed).hex(),
    }


def verify_approval(model_path: Path, version: int, approval: dict, trusted_public_key: bytes) -> list[str]:
    problems: list[str] = []
    h = file_hash(model_path)
    if approval.get("model_sha256") != h:
        problems.append("hash do modelo não confere com o da aprovação (o .onnx mudou após assinar?)")
    if int(approval.get("version", -1)) != int(version):
        problems.append(f"versão da aprovação ({approval.get('version')}) difere da pedida ({version})")
    try:
        sig = bytes.fromhex(approval["signature"])
    except (KeyError, ValueError):
        return problems + ["assinatura ausente ou malformada"]
    if not ed25519_pure.verify(approval_message(h, version), sig, trusted_public_key):
        problems.append("assinatura Ed25519 inválida para a chave de aprovador confiável")
    return problems


def _cmd_keygen(_args: argparse.Namespace) -> int:
    seed = ed25519_pure.generate_seed()
    pub = ed25519_pure.derive_public_key(seed)
    print("# Guarde a seed em segredo (variável de ambiente), NUNCA versione:")
    print(f"{APPROVER_SEED_ENV}={seed.hex()}")
    print(f"# Chave pública (pode versionar / passar a --approver-pubkey):\n{pub.hex()}")
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    seed_hex = os.environ.get(APPROVER_SEED_ENV, "").strip()
    if not seed_hex:
        print(f"erro: defina {APPROVER_SEED_ENV} (seed hex do aprovador) no ambiente.", file=sys.stderr)
        return 2
    registry = ModelRegistry(args.registry)
    mv = registry.get(args.version)
    if mv is None:
        print(f"erro: versão {args.version} não existe no registro.", file=sys.stderr)
        return 2
    approval = issue_approval(Path(mv.model_path), args.version, bytes.fromhex(seed_hex))
    Path(args.out).write_text(json.dumps(approval, indent=2), encoding="utf-8")
    print(f"aprovação emitida para v{args.version} ({approval['model_sha256'][:12]}…) -> {args.out}")
    return 0


def _cmd_promote(args: argparse.Namespace) -> int:
    registry = ModelRegistry(args.registry)
    mv = registry.get(args.version)
    if mv is None:
        print(f"erro: versão {args.version} não existe no registro.", file=sys.stderr)
        return 2
    approval = json.loads(Path(args.approval).read_text(encoding="utf-8"))
    trusted = bytes.fromhex(args.approver_pubkey)
    problems = verify_approval(Path(mv.model_path), args.version, approval, trusted)
    if problems:
        print("promoção RECUSADA:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1

    # Troca atômica do modelo de produção que o .NET carrega.
    prod_path = Path(args.production_path)
    prod_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = prod_path.with_suffix(".onnx.tmp")
    shutil.copyfile(mv.model_path, tmp)
    os.replace(tmp, prod_path)

    promoted = registry.promote(args.version, approval={"approver_public_key": approval.get("approver_public_key"),
                                                        "model_sha256": approval.get("model_sha256")})
    print(f"promovido (aprovação humana verificada): v{promoted.version} -> {prod_path}")
    return 0


def main(argv=None) -> int:
    repo = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description="Promove um candidato a produção sob aprovação humana (Ed25519).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="Gera par de chaves de aprovador de modelo.")
    k.set_defaults(func=_cmd_keygen)

    a = sub.add_parser("approve", help="Aprovador humano assina uma versão de modelo.")
    a.add_argument("--registry", type=Path, default=repo / "ml-pipeline" / "models" / "registry.json")
    a.add_argument("--version", type=int, required=True)
    a.add_argument("--out", required=True)
    a.set_defaults(func=_cmd_approve)

    p = sub.add_parser("promote", help="Promove (verifica a assinatura e troca o modelo de produção).")
    p.add_argument("--registry", type=Path, default=repo / "ml-pipeline" / "models" / "registry.json")
    p.add_argument("--version", type=int, required=True)
    p.add_argument("--approval", required=True)
    p.add_argument("--approver-pubkey", required=True)
    p.add_argument("--production-path", type=Path,
                   default=repo / "ml-pipeline" / "models" / "kestrelward_anomaly.onnx")
    p.set_defaults(func=_cmd_promote)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
