# ADR 015 — Threat-intel agendado com propostas sob aprovação humana

- **Status:** aceito
- **Data:** 2026-12-23
- **Etapa:** 13 (`KestrelWard-123318`)
- **Contexto relacionado:** ADR 010 (catálogo de assinaturas), ADR 014 (flood L7), Etapa 9 (pontuação por ator),
  Etapa 11 (aprovação humana + assinatura Ed25519 no Responder).

## Contexto

Uma defesa precisa acompanhar o cenário de ameaças (CVEs explorados, técnicas novas, indicadores de abuso). A
tentação é puxar feeds e **aplicar** regras automaticamente. Isso é perigoso: uma regra ruim vinda da web gera
falso-positivo em produção, e um feed comprometido vira um vetor de ataque contra o próprio defensor.

## Decisão

1. **Job agendado, agnóstico de nuvem.** Um CLI Python (`tools/KestrelWard.ThreatIntel/`) puxa feeds públicos
   (CISA KEV, NVD, MITRE ATT&CK, abuse.ch, GreyNoise), normaliza para um modelo interno, armazena numa base
   append-only encadeada por hash e **propõe** regras. Qualquer agendador o roda (Cloud Scheduler, EventBridge,
   Container Apps Job, cron).

2. **Offline por padrão.** O job lê fixtures; `--live` é opt-in e a única forma de tocar a rede. As URLs dos feeds
   são uma **allowlist fixa no código** — nunca se busca URL arbitrária. Nenhum dado do cliente sai; só leitura de
   JSON público. Segredo (API key do GreyNoise) só vem de variável de ambiente; sem ele, o feed é pulado.

3. **Proposta determinística, sem LLM nesta etapa.** O mapeamento intel→proposta é por regra, não por modelo. Só se
   propõe **assinatura** quando há frase literal concreta (ex.: caminho de URL de malware); nunca se infere payload de
   CVE a partir de texto livre. O enriquecimento por LLM fica para a Etapa 15 (RAG), plugável. Isto mantém a etapa
   testável, determinística e grátis.

4. **Portão de aprovação humana em duas camadas.**
   - **No motor:** o `SignatureCatalog` recusa carregar famílias com `status` diferente de `approved`. Uma proposta é
     fisicamente inerte até um humano mudar o status. O guardião vive no Core, não numa convenção externa.
   - **Na promoção:** promover exige token Ed25519 assinado por um aprovador humano, amarrado ao hash do arquivo
     (mesma separação de privilégio do Responder). O caminho comum é o PR revisado.

## Alternativas consideradas

- **Auto-aplicar regras do feed.** Rejeitada: viola o princípio "humano aprova regra vinda da web" e cria risco de
  falso-positivo e de feed-como-vetor.
- **Guardião só por convenção (pasta separada).** Rejeitada como única proteção: um erro de configuração aplicaria a
  proposta. O guardião no motor é à prova disso.
- **Usar LLM já nesta etapa para gerar regras.** Adiada: acopla a etapa a um provedor e a torna não-determinística
  antes de termos a abstração de provedor (Etapa 15) e os guardrails de LLMOps.

## Consequências

- **Positivas:** acompanha o mundo com humano no controle; trilha auditável; agnóstico de nuvem; nada vindo da web se
  aplica sozinho; a garantia de inércia é verificada no motor e por testes.
- **Custos:** a maioria dos CVEs vira nota de cobertura, não regra (honesto, mas menos "mágico"); reputação de IP é
  limitada por NAT/IP efêmero (por isso alimenta a pontuação, não bloqueia); a qualidade depende do feed e da revisão
  humana por projeto.
