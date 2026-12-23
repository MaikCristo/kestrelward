# Prova da Etapa 12 (local, ponta a ponta): abuso e flood na camada 7

**Ambiente:** laboratório local, sem nenhum alvo externo e sem nuvem.
- `lab_backend.py` em 127.0.0.1:5000, com rotas inertes `/produtos` (página comum) e `/api/reports/*` (rota "cara").
- `KestrelWard.Gateway` (Release) em 127.0.0.1:18090, `Response:Mode=Enforce`, resposta silenciosa (404). **Um Gateway
  novo por perfil**, para o estado de ator em memória começar limpo (a contenção dura 15 min).
- `flood_campaign.py` sob as 4 travas do Adversary + a 5ª trava do flood (`authorize_flood`: tetos rígidos de RPS,
  duração e total; alvo obrigatoriamente loopback/privado). Grant Ed25519 com a técnica `l7_flood`.

**Limiares afinados para a prova (env `KestrelWard__Flood__*`):** `SignalCooldownSeconds=0` e limiares baixos, para o
resultado ser rápido e determinístico. **Os padrões do produto são conservadores de propósito** (cooldown 30 s,
rajada 120/janela): um flood precisa ser sustentado para conter o ator sozinho; a resposta imediata a flood é o rate
limit na borda de rede.

**O flood NÃO é um gerador de DoS:** teto rígido de 150 RPS, 15 s e 2000 requisições, só contra laboratório. Para teste
de carga real, a recomendação é k6/JMeter/Locust no ambiente do cliente.

**Leitura rápida:**
- Cada perfil disparou o sinal `KW-L7-*` esperado e **conteve o ator** (as requisições seguintes viram 404 silencioso):
  rajada em ~0,8 s, flood sustentado em ~1,3 s, martelo de rota cara em ~1,2 s.
- Depois de contido, o backend para de receber (as "absorvidas" nunca chegam ao app).
- Saíram alertas de alta fidelidade (`KW-RESPONSE-ACTOR-CONTAINED` e `KW-RESPONSE-ACTOR-SCORE-THRESHOLD`), não um por
  requisição. Nenhum segredo na telemetria.
- Flood **distribuído** e **surto global** exigem IPs de origem distintos (não se simulam por loopback) e estão provados
  na suíte do Core (`L7FloodDetectorTests`, `L7FloodIntegrationTests`).

## Resultado por perfil

| Perfil | Sinal esperado | Visto no OCSF | Enviadas | Chegaram ao backend | Absorvidas | Contido | Tempo até conter |
|---|---|---|---|---|---|---|---|
| `burst` | KW-L7-BURST | KW-L7-BURST | 240 | 48 | 192 | ✅ | 795 ms |
| `sustained` | KW-L7-SUSTAINED | KW-L7-SUSTAINED | 200 | 33 | 167 | ✅ | 1327 ms |
| `route-hammer` | KW-L7-ROUTE-HAMMER | KW-L7-ROUTE-HAMMER | 100 | 23 | 77 | ✅ | 1157 ms |

(Todos os perfis: **OK ✅**. 2 alertas de alta fidelidade por perfil; telemetria sem segredos.)

## O que esta prova NÃO cobre

- **Não é anti-DDoS.** Ataque volumétrico satura a rede antes da aplicação; mitiga-se na borda de rede/CDN (Cloud Armor,
  AWS WAF/Shield, Azure Front Door, Cloudflare). O KestrelWard **recomenda** a regra (MCP `recommend_rate_limit_rule`,
  multi-nuvem), não a aplica.
- **Flood distribuído e surto global** só por testes do Core (precisam de IPs de origem distintos).
- Limiares afinados para a demo; os padrões do produto são mais conservadores.
- Estado por réplica (cada instância conta sozinha). Prova no SEC pendente.
