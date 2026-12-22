# ADR 012 — Abuso de autenticação e de API na borda

- **Status:** Aceito
- **Data:** 2026-12-22
- **Ticket:** KestrelWard-123315 (Etapa 10)
- **Relacionada:** ADR 011 (motor de resposta graduada)

## Contexto

Força bruta, credential stuffing, JWT forjado, token roubado e enumeração de objetos (IDOR/BOLA) estão entre os ataques
mais comuns contra APIs (OWASP API Top 10: API1 BOLA, API2 Broken Authentication) e são exatamente o que um agente
ofensivo automatizado faz depois de achar a tela de login. Nenhum deles tem "payload": um palpite de senha é uma
requisição legítima. O catálogo de assinaturas da Etapa 8 não os vê.

## Decisão

1. **Um detector comportamental (`IAuthAbuseDetector`) que alimenta o motor da Etapa 9, sem um segundo motor de
   bloqueio.** Os sinais (`AbuseSignal`) entram na mesma pontuação por ator, na mesma escala de severidade das
   assinaturas. Modo, resposta silenciosa, allowlist, freio de emergência e alertas são herdados.
2. **Dois momentos de observação.** Antes do backend: inspeção estrutural do JWT e "este ator já está marcado?"; é aí
   que o Enforce bloqueia. Depois do backend: o status revela a falha de login, o token rejeitado e o objeto negado. Essa
   evidência entra com `AfterResponse = true`: o motor só acumula, alerta e pode conter; nunca decide "bloquear esta
   requisição", que já passou.
3. **Não validar a assinatura do JWT na borda.** A chave pertence ao IdP/backend; colocá-la no Gateway aumentaria a
   superfície de ataque. A borda vê o que nunca é legítimo (`alg=none`, `jwk` embutido, `kid` com travessia, datas
   impossíveis) e infere a forja de assinatura pelos 401 repetidos do backend.
4. **Sinais sem ator atribuível são só alerta.** Sessão usada de várias origens, conta atacada por muitos IPs e onda
   global de falhas não pontuam ninguém: conter um IP poderia conter a vítima, e bloquear a conta daria ao atacante um
   botão para trancá-la (princípio 7: a resposta não pode virar arma).
5. **Privacidade por construção.** A conta vira HMAC-SHA256 com chave aleatória por processo, só em memória; o token
   vira SHA-256 truncado; a senha nunca é lida. A telemetria leva só `account_ref` (12 caracteres do HMAC).
6. **Leitura do corpo só onde é preciso:** `POST` aos `LoginPaths`, com `Content-Length` conhecido e até 8 KiB,
   assíncrona e com `EnableBuffering` + rebobinagem, para o backend receber o corpo intacto.
7. **Memória limitada:** janelas deslizantes, tetos por estrutura e `MaxTrackedKeys`. Sob inundação de chaves novas o
   detector para de rastrear (falha aberto) em vez de crescer sem limite.

## Alternativas consideradas

- **Validar o JWT no Gateway com o JWKS do IdP.** Daria certeza imediata da forja, mas exige distribuir chaves e
  configuração de IdP para a borda. Fica como extensão opcional futura (`IJwtValidator`), não como padrão.
- **Bloquear a conta atacada (lockout).** Rejeitado: é o DoS mais barato que existe contra um usuário específico.
- **Contar falhas pelo cabeçalho `WWW-Authenticate` ou pelo corpo da resposta.** Frágil e dependente de framework; o
  status HTTP, com `LoginSuccessStatusCodes` para os casos MVC, cobre a maioria.

## Consequências

- Positivas: força bruta, forja de JWT e enumeração são barradas antes do backend em Enforce, com prova local
  reproduzível (`auth_proof.py`: 0 vazamentos após o primeiro bloqueio nas três técnicas); o SOC ganha
  `list_auth_abuse_events` no MCP.
- Negativas: ator = IP (proxies rotativos ficam abaixo do limiar por IP); estado por réplica; NAT corporativo pode
  cruzar o limiar de força bruta (mitigação: `AllowlistCidrs`, limiar ajustável e Monitor antes do Enforce).
- A forja de assinatura só é reconhecida depois de alguns 401: os primeiros tokens forjados chegam ao backend, que é
  quem de fato os rejeita.
