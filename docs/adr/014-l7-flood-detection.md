# ADR 014 — Detecção de abuso/flood na camada 7 (não anti-DDoS)

- **Status:** Aceito
- **Data:** 2026-12-23
- **Ticket:** KestrelWard-123317 (Etapa 12)
- **Relacionadas:** ADR 011 (motor de resposta graduada), ADR 012 (abuso de auth/API)

## Contexto

Falta ao KestrelWard ver o abuso que não tem payload nem credencial: alguém simplesmente pedindo demais. Rajada,
flood sustentado, uma rota cara (relatório, exportação, GraphQL) martelada. É tentador vender isso como "anti-DDoS",
mas seria desonesto: um ataque volumétrico satura a rede antes de chegar ao app, e quem o resolve é a borda de
rede/CDN (Cloud Armor, AWS Shield, Azure DDoS Protection, Cloudflare). A borda da aplicação só vê o que já passou.

## Decisão

1. **Detectar na app, mitigar na borda de rede.** O KestrelWard produz sinais `KW-L7-*` e recomenda a regra de rate
   limit para a nuvem do cliente (multi-nuvem, via MCP). Ele não tenta ser o rate limiter de borda.
2. **Os sinais alimentam o motor da Etapa 9; não há um segundo motor.** Mesma escala de severidade, mesma pontuação por
   ator, mesmos freios. Reaproveita contenção, allowlist, modo Monitor/Enforce e alertas.
3. **Nenhum sinal de flood bloqueia uma requisição isolada (`MayBlock = false`).** Uma rajada não é prova de ataque
   (NAT, job de integração). Só o acúmulo sustentado contém o ator. Essa é a diferença para as assinaturas da Etapa 8,
   em que um único `UNION SELECT` já bloqueia.
4. **Sinais sem ator atribuível são só alerta** (`AlertOnly`): flood distribuído (muitos IPs numa rota cara) e surto
   global. Conter aí derrubaria usuários legítimos (princípio 7). Viram alerta + recomendação de regra de borda.
5. **Cooldown por sinal (padrão 30 s).** Evita que um pico de um segundo infle o placar do ator. O efeito colateral
   assumido: a contenção por flood é lenta de propósito; a resposta rápida a flood é o rate limit na borda.
6. **Linha de base global por EWMA com aquecimento.** O surto global é relativo ao tráfego normal aprendido, não a um
   número fixo, para se adaptar a aplicações de volumes diferentes.
7. **Estado em memória, por processo e limitado.** Janelas deslizantes por ator e por rota cara, com teto de chaves e
   poda por inatividade (fail-open sob pressão de memória: para de rastrear novas chaves em vez de crescer sem limite).
8. **O flood do Adversary é um exercício de detecção, não um DoS.** Fica preso às 4 travas gerais e a uma 5ª trava só
   dele (`ScopeGuard.authorize_flood`): tetos rígidos de RPS, duração e total de requisições, e alvo obrigatoriamente
   em loopback ou rede privada. Para teste de carga real, a recomendação é usar k6/JMeter/Locust no ambiente do cliente.

## Consequências

- **Positivas:** cobre uma classe comum de abuso sem prometer o que não entrega; honesto sobre DDoS; reaproveita o
  motor existente; recomendação multi-nuvem reforça o posicionamento agnóstico.
- **Negativas:** contenção por flood é lenta (por escolha); estado por réplica; ator = IP tem os limites de sempre.
- **Aberto:** estado compartilhado entre réplicas; o flood distribuído do Adversary (IPs de origem distintos) depende
  de confiar em X-Forwarded-For, então fica coberto só pela suíte de testes, não pelo gerador de carga.
