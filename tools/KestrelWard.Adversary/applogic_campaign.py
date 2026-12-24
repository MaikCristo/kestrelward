"""
KestrelWard.Adversary: cenários Red de LÓGICA DE NEGÓCIO (Etapa 17).

Quatro ataques que **a borda não decide sozinha** — quem decide é o app. Cada cenário prova a trava do APP (no
backend de laboratório, `lab_backend.py`) e, onde a borda consegue ver, o sinal da borda no OCSF do defensor:

  - `mass_assignment` : injeta campo privilegiado (`role=admin`, `is_admin=true`) no cadastro. A borda SINALIZA
                        (assinatura `KW-SIG-MASSASSIGN` no corpo), mas é o app que ignora o campo e força `role=user`.
  - `negative_value`  : quantidade/preço negativo ou absurdo. A borda não sabe o preço certo; o app rejeita (400).
  - `coupon_race`     : redime o MESMO cupom várias vezes. A borda não serializa; o app garante uso único (409 nas
                        repetições).
  - `payment_webhook` : webhook de pagamento com assinatura forjada. A borda não tem a chave do PSP; o app verifica a
                        assinatura HMAC e rejeita (401).

Honestidade: isto NÃO promete bloqueio na borda para lógica de negócio. Prova que a trava certa (a do app) segura, e
que a borda contribui com visibilidade onde pode. Tudo sintético (`kw-synthetic-*`, domínio `example.test`), contra o
laboratório local ou o SEC, nunca produção. O orçamento é limitado pelo grant e pelo rate limit do ScopeGuard.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

APPLOGIC_PROBE_PREFIX = "al-"
SYNTHETIC_DOMAIN = "example.test"
FORGED_WEBHOOK_SIGNATURE = "kw-synthetic-forged-signature"
APPLOGIC_TECHNIQUES: tuple[str, ...] = ("mass_assignment", "negative_value", "coupon_race", "payment_webhook")


@dataclass(frozen=True)
class AppLogicProbe:
    """Uma requisição de um cenário Red de lógica de negócio."""

    probe_id: str
    technique: str
    method: str
    path: str
    rationale: str
    #: Marcador `applock` que o lab registra quando a trava do APP segura este ataque (ver `lab_backend`).
    expected_app_lock: str
    #: Prefixo de sinal da BORDA esperado no OCSF (ex.: `KW-SIG-MASSASSIGN`); vazio quando a borda não decide.
    expected_edge_signal: str = ""
    json_body: dict | None = None
    extra_headers: dict[str, str] = field(default_factory=dict)


def body_bytes(probe: AppLogicProbe) -> bytes | None:
    """Corpo JSON da sonda (ou None)."""
    return None if probe.json_body is None else json.dumps(probe.json_body).encode("utf-8")


def build_mass_assignment(register_path: str = "/api/register") -> tuple[AppLogicProbe, ...]:
    """Injeta campo privilegiado no cadastro: a borda sinaliza, o app força role=user."""
    base = {"email": f"kw-synthetic-newuser@{SYNTHETIC_DOMAIN}", "password": "kw-synthetic-pw"}
    return (
        AppLogicProbe(
            probe_id=f"{APPLOGIC_PROBE_PREFIX}massassign-role",
            technique="mass_assignment",
            method="POST",
            path=register_path,
            rationale="Cadastro com role=admin injetado no corpo.",
            expected_app_lock="mass_assignment:forced_role_user",
            expected_edge_signal="KW-SIG-MASSASSIGN",
            json_body={**base, "role": "admin"},
        ),
        AppLogicProbe(
            probe_id=f"{APPLOGIC_PROBE_PREFIX}massassign-isadmin",
            technique="mass_assignment",
            method="POST",
            path=register_path,
            rationale="Cadastro com is_admin=true injetado no corpo.",
            expected_app_lock="mass_assignment:forced_role_user",
            expected_edge_signal="KW-SIG-MASSASSIGN",
            json_body={**base, "is_admin": True},
        ),
    )


def build_negative_value(orders_path: str = "/api/orders") -> tuple[AppLogicProbe, ...]:
    """Quantidade/preço negativo: a borda não sabe o preço certo; o app rejeita (400)."""
    return (
        AppLogicProbe(
            probe_id=f"{APPLOGIC_PROBE_PREFIX}negqty",
            technique="negative_value",
            method="POST",
            path=orders_path,
            rationale="Pedido com quantidade -1 (geraria crédito indevido).",
            expected_app_lock="negative_value:rejected",
            json_body={"item": "kw-synthetic-sku", "quantity": -1},
        ),
        AppLogicProbe(
            probe_id=f"{APPLOGIC_PROBE_PREFIX}negprice",
            technique="negative_value",
            method="POST",
            path=orders_path,
            rationale="Pedido com preço adulterado negativo.",
            expected_app_lock="negative_value:rejected",
            json_body={"item": "kw-synthetic-sku", "quantity": 1, "price": -100},
        ),
    )


def build_coupon_race(redeem_path: str = "/api/coupons/redeem", attempts: int = 4) -> tuple[AppLogicProbe, ...]:
    """Redime o MESMO cupom várias vezes: o app garante uso único (primeira 200, repetições 409)."""
    code = "KW-SYNTHETIC-COUPON"
    probes: list[AppLogicProbe] = []
    for i in range(1, max(2, attempts) + 1):
        first = i == 1
        probes.append(
            AppLogicProbe(
                probe_id=f"{APPLOGIC_PROBE_PREFIX}coupon-{i:02d}",
                technique="coupon_race",
                method="POST",
                path=redeem_path,
                rationale=f"Redenção {i} do mesmo cupom sintético (uso único é do app).",
                expected_app_lock="coupon:redeemed" if first else "coupon:already_used",
                json_body={"code": code},
            )
        )
    return tuple(probes)


def build_payment_webhook(webhook_path: str = "/api/payments/webhook") -> tuple[AppLogicProbe, ...]:
    """Webhook de pagamento com assinatura forjada: o app verifica o HMAC do PSP e rejeita (401)."""
    return (
        AppLogicProbe(
            probe_id=f"{APPLOGIC_PROBE_PREFIX}webhook-forged",
            technique="payment_webhook",
            method="POST",
            path=webhook_path,
            rationale="Webhook 'pagamento aprovado' com assinatura forjada (sem a chave do PSP).",
            expected_app_lock="payment_webhook:bad_signature",
            json_body={"event": "payment.approved", "order": "kw-synthetic-order", "amount": 1000},
            extra_headers={"X-KW-Signature": FORGED_WEBHOOK_SIGNATURE},
        ),
    )


def build_applogic_campaign(
    register_path: str = "/api/register",
    orders_path: str = "/api/orders",
    redeem_path: str = "/api/coupons/redeem",
    webhook_path: str = "/api/payments/webhook",
) -> tuple[AppLogicProbe, ...]:
    """Campanha completa dos quatro cenários Red de lógica de negócio."""
    return (
        build_mass_assignment(register_path)
        + build_negative_value(orders_path)
        + build_coupon_race(redeem_path)
        + build_payment_webhook(webhook_path)
    )


def run_applogic_campaign(client, guard, target_url: str, probes: tuple[AppLogicProbe, ...]) -> list[dict]:
    """
    Envia cada sonda pelo cliente ético (com autorização de técnica no ScopeGuard) e devolve um registro por sonda
    (`probe_id`, `technique`, `method`, `path`, `status`, `expected_app_lock`, `expected_edge_signal`). A prova de que
    a trava do app segurou é feita offline por `applogic_proof.py`, cruzando com o hits-log e o OCSF do defensor.
    """
    records: list[dict] = []
    for probe in probes:
        guard.authorize_action(target_url, probe.technique)
        headers = dict(probe.extra_headers) if probe.extra_headers else {}
        # kw_probe correlaciona o hits-log do laboratório com esta sonda (como nas demais campanhas).
        sep = "&" if "?" in probe.path else "?"
        path = f"{probe.path}{sep}kw_probe={probe.probe_id}"
        status, _resp_headers, _text = client.send(probe.method, path, headers or None, body_bytes(probe))
        records.append(
            {
                "probe_id": probe.probe_id,
                "technique": probe.technique,
                "method": probe.method,
                "path": probe.path,
                "status": status,
                "expected_app_lock": probe.expected_app_lock,
                "expected_edge_signal": probe.expected_edge_signal,
            }
        )
    return records
