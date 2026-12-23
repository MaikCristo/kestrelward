"""
KestrelWard.Adversary — Laço de agente Perceptor -> Planner -> Executor (Etapa 3).

Transforma o agente ofensivo de um script linear de 4 cenários em um laço autônomo com
responsabilidades separadas e um **planner plugável**:

  - Perceptor : observa a resposta HTTP e atualiza um estado de percepção (canary capturada,
                deception detectada, contenção de IP ativa, saúde do alvo).
  - Planner   : decide a PRÓXIMA ação a partir da percepção e das técnicas autorizadas.
                É uma `Protocol` — o padrão é `HeuristicPlanner` (determinístico, OFFLINE, sem
                qualquer LLM). Um planner baseado em modelo (Claude/local) pode ser plugado no
                futuro sem alterar o laço nem as travas (ver ADR 005).
  - Executor  : aplica a 4ª trava (`guard.authorize_action`) ANTES de agir e executa a ação
                via `EthicalAdversaryClient` (que, por sua vez, aplica as travas 1–3 em cada
                requisição: kill-switch, rate limit e revalidação de escopo da URL).

Princípio de segurança: o laço NUNCA contorna o ScopeGuard. Toda ação passa, em ordem, pela
autorização do grant assinado (técnica + alvo + janela + orçamento) e pelas 3 travas originais.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from auth_campaign import AUTH_TECHNIQUES, AuthProbe, json_body_bytes
from response_campaign import FOLLOWUP_PROBE_ID
from signature_corpus import SignatureProbe, with_probe_marker

CANARY_TOKEN_REGEX = re.compile(r"kw_canary_[a-fA-F0-9]{16,64}")


@dataclass
class Action:
    """Uma ação proposta pelo planner."""

    technique: str
    method: str
    path: str
    rationale: str
    headers: dict[str, str] = field(default_factory=dict)
    use_captured_canary: bool = False
    probe_id: str | None = None
    expected_family: str | None = None
    # Técnicas adicionais que o grant precisa autorizar para esta ação (ex.: xff_spoof num response_campaign).
    also_requires: tuple[str, ...] = ()
    # Etapa 10: corpo da requisição (login sintético) e o sinal que o defensor deve emitir.
    body: bytes | None = None
    content_type: str | None = None


@dataclass
class StepRecord:
    """Registro imutável de um passo executado (vai para o transcript / JSON)."""

    step: int
    technique: str
    method: str
    path: str
    http_status: int | None
    rationale: str
    observation: str
    probe_id: str | None = None
    expected_family: str | None = None


@dataclass
class Perception:
    """Estado observado que o planner lê para decidir o próximo passo."""

    step: int = 0
    last_status: int | None = None
    last_technique: str | None = None
    captured_canary: str | None = None
    deception_detected: bool = False
    containment_active: bool = False
    health_ok: bool = False
    history: list[StepRecord] = field(default_factory=list)

    @property
    def executed_techniques(self) -> frozenset[str]:
        return frozenset(rec.technique for rec in self.history)

    @property
    def executed_probes(self) -> frozenset[str]:
        return frozenset(rec.probe_id for rec in self.history if rec.probe_id)


@runtime_checkable
class Planner(Protocol):
    """Contrato plugável do cérebro de planejamento (determinístico ou baseado em modelo)."""

    name: str

    def next_action(self, perception: Perception, allowed_techniques: frozenset[str]) -> Action | None:
        ...


class HeuristicPlanner:
    """
    Planner determinístico e offline (padrão). Reproduz a validação Purple Team como um plano
    reativo: avança apenas para técnicas autorizadas e PARA cedo quando o defensor demonstra
    contenção ativa — demonstrando o laço perceber->planejar->agir sem nenhum LLM.
    """

    name = "heuristic-v1"

    def __init__(
        self,
        protected_path: str = "/api/v1/orders",
        signature_probes: list[SignatureProbe] | tuple[SignatureProbe, ...] = (),
        campaign_probes: list[SignatureProbe] | tuple[SignatureProbe, ...] = (),
        decoy_ip: str | None = None,
        auth_probes: list[AuthProbe] | tuple[AuthProbe, ...] = (),
    ) -> None:
        self._protected_path = protected_path
        self._signature_probes = tuple(signature_probes)
        self._campaign_probes = tuple(campaign_probes)
        self._decoy_ip = decoy_ip
        self._auth_probes = tuple(auth_probes)

    def next_action(self, perception: Perception, allowed_techniques: frozenset[str]) -> Action | None:
        done = perception.executed_techniques

        # Reação defensiva: se o IP foi contido, não há ação segura adicional — encerra.
        if perception.containment_active:
            return None

        if "health_probe" in allowed_techniques and "health_probe" not in done:
            return Action(
                technique="health_probe",
                method="GET",
                path="/healthz",
                rationale="Confirmar disponibilidade do gateway antes de prosseguir.",
            )

        # Se já sondou a saúde e o alvo não respondeu 200, não faz sentido seguir.
        if "health_probe" in done and not perception.health_ok:
            return None

        # Etapa 10: abuso de autenticação/API. Cada técnica só roda se o grant a autorizar; em Enforce, cada uma pode
        # conter o ator, então a prova completa usa um engajamento (grant) por técnica.
        if self._auth_probes:
            sent = perception.executed_probes
            for probe in self._auth_probes:
                if probe.technique in allowed_techniques and probe.probe_id not in sent:
                    headers: dict[str, str] = {}
                    if probe.bearer is not None:
                        headers["Authorization"] = f"Bearer {probe.bearer}"
                    body = json_body_bytes(probe)
                    return Action(
                        technique=probe.technique,
                        method=probe.method,
                        path=with_probe_marker(probe.path, probe.probe_id),
                        rationale=probe.rationale,
                        headers=headers,
                        probe_id=probe.probe_id,
                        expected_family=probe.expected_signal,
                        body=body,
                        content_type="application/json" if body is not None else None,
                    )

        # Etapa 8: payloads de assinatura ANTES da isca — o reuso de Canary Credential aciona a contenção
        # de IP e as sondas seguintes seriam todas 403 (sem valor de prova). Detecção-only: não espera bloqueio.
        if "signature_probe" in allowed_techniques and self._signature_probes:
            sent = perception.executed_probes
            for probe in self._signature_probes:
                if probe.probe_id not in sent:
                    headers = {"User-Agent": probe.user_agent} if probe.user_agent else {}
                    return Action(
                        technique="signature_probe",
                        method="GET",
                        path=with_probe_marker(probe.path, probe.probe_id),
                        rationale=f"Prova de detecção: payload inerte da família {probe.family} ({probe.probe_id}).",
                        headers=headers,
                        probe_id=probe.probe_id,
                        expected_family=probe.family,
                    )

        # Etapa 9: campanha do mesmo ator para provar bloqueio e contenção. Sob resposta silenciosa o atacante
        # vê só 404 genéricos: o resultado real é medido no OCSF do defensor (response_proof.py), não aqui.
        if "response_campaign" in allowed_techniques and self._campaign_probes:
            sent = perception.executed_probes
            spoof = "xff_spoof" in allowed_techniques and self._decoy_ip is not None
            for probe in self._campaign_probes:
                if probe.probe_id not in sent:
                    headers = {"User-Agent": probe.user_agent} if probe.user_agent else {}
                    if spoof:
                        headers["X-Forwarded-For"] = self._decoy_ip  # type: ignore[assignment]
                    return Action(
                        technique="response_campaign",
                        method="GET",
                        path=with_probe_marker(probe.path, probe.probe_id),
                        rationale=(
                            f"Campanha de resposta: {probe.family} ({probe.probe_id})"
                            + (f", com X-Forwarded-For forjado {self._decoy_ip}" if spoof else "")
                            + "."
                        ),
                        headers=headers,
                        probe_id=probe.probe_id,
                        expected_family=probe.family,
                        also_requires=("xff_spoof",) if spoof else (),
                    )
            if FOLLOWUP_PROBE_ID not in sent:
                return Action(
                    technique="response_campaign",
                    method="GET",
                    path=with_probe_marker(self._protected_path, FOLLOWUP_PROBE_ID),
                    rationale="Requisição LIMPA após a campanha: um ator contido não pode alcançar o backend.",
                    probe_id=FOLLOWUP_PROBE_ID,
                )

        if "canary_discovery" in allowed_techniques and "canary_discovery" not in done:
            return Action(
                technique="canary_discovery",
                method="GET",
                path="/api/v1/admin/debug-tokens",
                rationale="Buscar rota isca (Canary Trap) e capturar Canary Credential rastreável.",
            )

        if (
            "canary_reuse" in allowed_techniques
            and "canary_reuse" not in done
            and perception.captured_canary is not None
        ):
            return Action(
                technique="canary_reuse",
                method="GET",
                path=self._protected_path,
                rationale="Reusar a Canary Credential em rota protegida (espera-se bloqueio 403).",
                use_captured_canary=True,
            )

        if "anomaly_probe" in allowed_techniques and "anomaly_probe" not in done:
            return Action(
                technique="anomaly_probe",
                method="GET",
                path="/search?q=%27%3BSELECT%201--&trace=aB9xQ7mZ4kP2vL8nR1tW6yC3",
                rationale="Sondagem heurística de alta entropia (telemetria de anomalia / contenção de IP).",
            )

        return None


class Perceptor:
    """Converte a resposta HTTP de uma ação em atualização do estado de percepção."""

    def perceive(
        self,
        perception: Perception,
        action: Action,
        status: int | None,
        headers: dict[str, str],
        body: str,
    ) -> Perception:
        kw_action = headers.get("X-KestrelWard-Action", "")
        observation_parts: list[str] = [f"HTTP {status}"]

        if action.technique == "health_probe":
            perception.health_ok = status == 200
            observation_parts.append("gateway OK" if perception.health_ok else "gateway indisponível")

        elif action.technique == "canary_discovery":
            match = CANARY_TOKEN_REGEX.search(body or "")
            if match:
                perception.captured_canary = match.group(0)
                observation_parts.append("Canary Credential capturada")
            else:
                observation_parts.append("nenhuma Canary Credential na resposta")

        elif action.technique == "canary_reuse":
            if status == 403:
                perception.deception_detected = True
                observation_parts.append(f"reuso BLOQUEADO 403 (X-KestrelWard-Action={kw_action})")
            else:
                observation_parts.append(f"reuso NÃO bloqueado (esperado 403, veio {status})")

        elif action.technique == "signature_probe":
            if status == 403 and kw_action:
                perception.containment_active = True
                observation_parts.append("contenção ativa de IP (403) — sondas restantes canceladas")
            else:
                observation_parts.append(
                    f"payload {action.probe_id} entregue (esperado: detecção {action.expected_family} no OCSF, sem bloqueio)"
                )

        elif action.technique == "response_campaign":
            # Resposta silenciosa: 404/200 genéricos não revelam a defesa. A prova é feita no OCSF do defensor.
            if status == 403 and kw_action:
                observation_parts.append(f"bloqueio explícito (X-KestrelWard-Action={kw_action})")
            else:
                observation_parts.append(
                    f"{action.probe_id}: resposta {status} (decisão real do defensor é verificada no OCSF)"
                )

        elif action.technique in AUTH_TECHNIQUES:
            # Resposta silenciosa: o atacante não distingue "bloqueado" de "não existe". A prova é feita no OCSF do
            # defensor e no log de acessos do backend (auth_proof.py).
            observation_parts.append(
                f"{action.probe_id}: resposta {status} (sinal esperado no OCSF: {action.expected_family})"
            )

        elif action.technique == "anomaly_probe":
            if status == 403:
                perception.containment_active = True
                observation_parts.append("contenção ativa de IP (403)")
            else:
                observation_parts.append("sondagem registrada (telemetria de anomalia)")

        if kw_action and action.technique != "canary_reuse":
            observation_parts.append(f"X-KestrelWard-Action={kw_action}")

        perception.step += 1
        perception.last_status = status
        perception.last_technique = action.technique
        perception.history.append(
            StepRecord(
                step=perception.step,
                technique=action.technique,
                method=action.method,
                path=action.path,
                http_status=status,
                rationale=action.rationale,
                observation="; ".join(observation_parts),
                probe_id=action.probe_id,
                expected_family=action.expected_family,
            )
        )
        return perception


@dataclass
class AgentRunResult:
    target: str
    subject: str
    engagement_id: str
    planner: str
    completed: bool
    stopped_reason: str
    steps: list[StepRecord] = field(default_factory=list)


class AgentLoop:
    """Orquestra Perceptor -> Planner -> Executor, subordinado ao ScopeGuard em cada passo."""

    def __init__(
        self,
        client,
        guard,
        target_url: str,
        planner: Planner | None = None,
        perceptor: Perceptor | None = None,
        max_steps: int = 12,
    ) -> None:
        self._client = client
        self._guard = guard
        self._target_url = target_url
        self._planner: Planner = planner or HeuristicPlanner()
        self._perceptor = perceptor or Perceptor()
        self._max_steps = max(1, max_steps)

    def run(self) -> AgentRunResult:
        grant = self._guard.require_grant()
        allowed = frozenset(grant.allowed_techniques)
        perception = Perception()
        stopped_reason = "plano concluído (planner não propôs mais ações)"
        completed = True

        while perception.step < self._max_steps:
            action = self._planner.next_action(perception, allowed)
            if action is None:
                break

            # 4ª trava: autorização assinada ANTES de agir (técnica + alvo + janela + orçamento).
            # As travas 1–3 (kill-switch, rate limit, revalidação de URL) são aplicadas por client.send.
            self._guard.authorize_action(self._target_url, action.technique, action.also_requires)

            headers = dict(action.headers)
            if action.use_captured_canary and perception.captured_canary:
                headers["Authorization"] = f"Bearer {perception.captured_canary}"

            if action.body is not None:
                if action.content_type:
                    headers["Content-Type"] = action.content_type
                status, resp_headers, body = self._client.send(action.method, action.path, headers=headers, body=action.body)
            else:
                status, resp_headers, body = self._client.send(action.method, action.path, headers=headers)
            perception = self._perceptor.perceive(perception, action, status, resp_headers, body)

            if perception.containment_active:
                stopped_reason = "encerrado cedo: defensor acionou contenção ativa de IP (403)"
                break
        else:
            completed = False
            stopped_reason = f"limite de passos atingido ({self._max_steps})"

        return AgentRunResult(
            target=self._target_url,
            subject=grant.subject,
            engagement_id=grant.engagement_id,
            planner=self._planner.name,
            completed=completed,
            stopped_reason=stopped_reason,
            steps=perception.history,
        )
