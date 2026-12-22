# ADR 011 — Motor de Resposta Graduada (detectar E agir)

- **Status:** Aceito
- **Data:** 2026-12-22
- **Ticket:** KestrelWard-123314 (Etapa 9)
- **Supera parcialmente:** o princípio "detecção ≠ bloqueio" das ADRs 007 e 010

## Contexto

Até a 0.9.0 o único bloqueio era o reuso de Canary Credential, que é um sinal de certeza absoluta, mas tardio: o
atacante precisa achar a isca e reusar a credencial. Um atacante automatizado (a ameaça-modelo ARTEX) dispara dezenas
de payloads por minuto contra parâmetros reais. Esperar um humano ler o alerta é perder a corrida. Ao mesmo tempo,
bloqueio automático mal feito é perigoso: falso-positivo derruba cliente, e um mecanismo de contenção ingênuo vira
arma de negação de serviço nas mãos do próprio atacante.

## Decisão

1. **Pontuação de confiança por requisição e por ator**, em janela deslizante, a partir das assinaturas (severidade,
   número de regras, número de famílias), das iscas e da anomalia. A anomalia só reforça um indício nomeado: sozinha não pontua.
2. **Escada de ações** com limiares configuráveis: alerta (12), bloqueio da requisição (6) e contenção do ator (30, TTL 15 min).
   Na isca, a deception vence o bloqueio.
3. **Monitor por padrão.** O motor vem ligado, mas só registra `WouldBlock`. Enforce é opt-in explícito.
   `DetectionMode = AuditOnly` força Monitor.
4. **Silencioso por padrão:** 404 sem corpo e sem cabeçalhos do KestrelWard. Os alertas vão fora de banda: OCSF Detection
   Finding (`class_uid` 2004) e webhook com HMAC-SHA256 + timestamp.
5. **Anti-abuso como requisito:** identidade = IP de conexão (o XFF só vale com proxy declarado); freio de emergência de
   contenções por minuto; teto de atores contidos e rastreados; agregação de eventos de ator contido; teto global de
   alertas; allowlist por CIDR com fail-fast; famílias só-monitor; `Release(ip)` manual.
6. **Estado em memória por processo**, com caminho rápido sem alocação para o tráfego sem sinal. Medido: ~7,5 µs por
   avaliação num lote com 1/3 de requisições sinalizadas.
   Compartilhamento entre réplicas fica para uma evolução do `Deception.Sql`.
7. **Prova:** técnicas `response_campaign` e `xff_spoof` no Adversary (IP isca restrito à RFC 5737) e `response_proof.py`,
   que mede bloqueio, tempo até a contenção, vazamento pós-contenção e atribuição ao IP forjado.

## Alternativas descartadas

- **Bloquear qualquer assinatura de PL1:** simples, mas um único indício fraco (XSS, scanner) derrubaria clientes.
  A pontuação separa "um indício" de "uma campanha".
- **Rate-limit genérico por IP:** não distingue o tráfego intenso legítimo do ataque. Fica para a Etapa 12 (flood L7), como sinal adicional.
- **Decisão por LLM:** fere o princípio 3 (LLM fora do hot-path): latência, custo e prompt-injection vindo do atacante.
- **Contenção compartilhada já nesta etapa:** exigiria mudar o contrato `ICanaryStateStore` e o schema Postgres. Foi
  adiada para não acoplar a primeira versão do motor a uma migração de banco.

## Consequências

- **Positivas:** o KestrelWard deixa de ser "só alarme". Na prova local, o ator foi contido na 3ª sonda em 0,87 s, com
  0 vazamentos, 0 atribuições ao IP forjado e 2 alertas. O corpus benigno em Enforce gerou 0 bloqueios.
- **Negativas e limites:** estado por réplica; ator = IP (NAT/CGNAT e rotação de IP); a campanha lenta não é contida; o
  404 silencioso pode diferir do 404 do backend; não há isolamento de workload (Etapa 11).
- **Versão:** `KestrelWard.Core` 0.9.0 → **0.10.0**, com mudança de comportamento **somente em Enforce**.
  O OCSF ganhou o bloco `response` e eventos `class_uid` 2004. A atualização do YamlDotNet para 18.1.2 (GHSA-r5w3-c3gf-w53h) entra junto.
