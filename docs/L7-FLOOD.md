# Abuso e flood na camada 7 (Etapa 12)

> **Resumo honesto. Isto NÃO é mitigação de DDoS.** Um ataque volumétrico de verdade (gigabits por segundo, milhões de
> pacotes) satura a rede antes de chegar à aplicação, e se resolve na **borda de rede ou na CDN** — Google Cloud Armor,
> AWS WAF/Shield, Azure Front Door, Cloudflare. O KestrelWard enxerga só o tráfego que já chegou ao app. O que ele faz,
> e faz bem: **detecta** picos e abuso de rotas caras por ator, **alimenta** a pontuação do motor de resposta (Etapa 9)
> para conter um atacante persistente, e **recomenda** a regra de rate limit certa para a borda da sua nuvem.

## Os sinais (`KW-L7-*`)

| Sinal | O que é | MITRE | Atribuível a um ator? |
|---|---|---|---|
| `KW-L7-BURST` | Rajada de requisições do mesmo ator numa janela curta | T1499.002 | Sim (pontua o ator) |
| `KW-L7-SUSTAINED` | Flood sustentado do mesmo ator por uma janela longa | T1499.002 | Sim |
| `KW-L7-ROUTE-HAMMER` | Um ator martelando uma rota cara (relatório, exportação, busca, GraphQL) | T1499.003 | Sim |
| `KW-L7-DISTRIBUTED` | Muitos atores distintos na mesma rota cara (L7 distribuído) | T1498.001 | **Não — só alerta** |
| `KW-L7-GLOBAL-SURGE` | Total de tráfego muito acima da linha de base aprendida | T1498 | **Não — só alerta** |

Nenhum sinal bloqueia uma requisição isolada: uma rajada legítima (um cliente atrás de NAT, um job de integração) não
leva 404 na cara. Os sinais atribuíveis **somam ponto ao ator**; um flood **sustentado** acumula o bastante para a
Etapa 9 conter o ator. Os sinais que a borda não consegue atribuir a ninguém (distribuído, surto global) são **só
alerta** — conter aí poderia derrubar usuários reais (princípio 7: a resposta não pode virar arma).

### Por que a contenção por flood é deliberadamente lenta

Cada sinal só é reemitido para o mesmo ator/rota a cada `SignalCooldownSeconds` (padrão 30 s). Isso evita que um flood
inflacione o placar artificialmente num pico de um segundo. A consequência honesta: um flood precisa ser **sustentado**
(minutos) para conter o ator sozinho. É uma escolha — preferimos não conter um IP por causa de uma rajada curta, que
pode ser legítima. Para uma resposta imediata a flood, a ferramenta certa é o rate limit na borda de rede (abaixo).

## Configuração (`KestrelWard:Flood`)

| Chave | Padrão | O que faz |
|---|---|---|
| `Enabled` | `true` | Liga a detecção (só observa; a ação é do motor da Etapa 9). |
| `WindowSeconds` | `10` | Janela curta da rajada. |
| `BurstRequestsPerWindow` | `120` | Requisições do ator na janela curta que viram rajada. |
| `SustainedWindowSeconds` / `SustainedRequestsPerWindow` | `60` / `600` | Flood sustentado. |
| `ExpensiveRoutePrefixes` | relatório/exportação/busca/GraphQL | Rotas caras (limiar menor). Ajuste para a sua app. |
| `RouteHammerRequestsPerWindow` | `40` | Um ator martelando uma rota cara. |
| `GlobalSurgeDetection` | `true` | Liga os sinais distribuído e de surto global (só alerta). |
| `DistinctActorsPerExpensiveRoute` | `80` | Atores distintos numa rota cara → distribuído. |
| `GlobalSurgeMultiplier` / `GlobalWarmupWindows` | `8×` / `6` | Surto global sobre a linha de base aprendida (EWMA), após aquecer. |
| `SignalCooldownSeconds` | `30` | Intervalo mínimo entre sinais iguais (anti-ruído). |
| `MaxTrackedKeys` | `50000` | Teto de memória antes da poda por inatividade. |

O detector é **só memória**, por processo. Com várias réplicas (Cloud Run, mais de um pod), cada uma conta sozinha —
mesma limitação do motor da Etapa 9. Compartilhar o estado é a evolução já prevista (`KestrelWard.Deception.Sql`).

## Mitigação na borda de rede (o lugar certo para flood/DDoS)

A detecção aqui vira **recomendação de regra** para a sua nuvem, via MCP (`recommend_rate_limit_rule`) ou pela tabela
abaixo. O KestrelWard é agnóstico de nuvem:

| Plataforma | Recurso |
|---|---|
| **GCP** | Cloud Armor, regra `rate-based-ban` por IP (e, para DDoS volumétrico, Cloud Armor Adaptive Protection). |
| **AWS** | WAF `RateBasedStatement` no ALB/CloudFront; Shield Advanced para volumétrico. |
| **Azure** | Front Door / Application Gateway WAF, `RateLimitRule`; Azure DDoS Protection para volumétrico. |
| **Cloudflare** | Rate Limiting Rules por `ip.src` e caminho. |
| **nginx / Envoy** | `limit_req` por `$binary_remote_addr` (mitigação na app, não substitui a borda de rede). |

Ligue o KestrelWard em **Monitor** primeiro, meça o tráfego real (a ferramenta MCP `list_l7_flood_events` ajuda) e só
então defina o limiar da regra de borda — um limiar apertado demais barra cliente legítimo.

## Prova

`tools/KestrelWard.Adversary/flood_campaign.py` gera um flood **limitado e autorizado** contra o laboratório (sob as 4
travas do Adversary + a 5ª trava do flood: tetos rígidos de RPS, duração e total, e alvo obrigatoriamente
loopback/privado). `flood_proof.py` cruza com o OCSF. Execução local:
[`docs/provas/etapa12-flood-l7-e2e-local.md`](provas/etapa12-flood-l7-e2e-local.md).

O flood do Adversary **não é um gerador de DoS**: é um exercício de detecção, com teto de RPS/duração no código. Para
teste de carga real no seu ambiente, use k6, JMeter ou Locust.

## Limites

- **Não é anti-DDoS.** Repetindo porque importa: volumétrico se resolve na rede/CDN, não aqui.
- **Estado por réplica.** Cada instância conta sozinha.
- **Ator = IP.** Atrás de NAT/CGNAT, muitos usuários compartilham um IP (por isso a rajada não bloqueia sozinha). Um
  atacante que troca de IP a cada requisição escapa da contenção por ator, mas aparece no surto global/distribuído (só alerta).
- **Flood distribuído e surto global** não são atribuíveis: viram alerta e recomendação de regra de borda, nunca bloqueio.
- **Só caminho e método.** O detector conta requisições; não inspeciona o corpo (isso é a Etapa 17).
