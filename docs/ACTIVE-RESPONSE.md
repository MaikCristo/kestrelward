# Motor de Resposta Graduada — KestrelWard (Etapa 9)

Até a versão 0.9.0, o KestrelWard detectava muito (3.196 assinaturas), mas só **agia** num caso: o reuso de uma Canary
Credential. Contra um atacante automatizado, que testa dezenas de payloads por minuto, isso é pouco. A Etapa 9
adiciona um **motor de resposta graduada**: o KestrelWard passa a **detectar e agir**, na medida da certeza.

> **Postura:** a resposta é proporcional à evidência, começa em modo **Monitor** (só simula) e tem freios contra o
> próprio abuso. Ela não promete "bloquear todo ataque": os números de prova e os limites estão nas seções abaixo.

## A escada de resposta

| Degrau | Quando | O que acontece |
|---|---|---|
| Observar | qualquer sinal | evento OCSF de tráfego (como antes) |
| **Alerta silencioso** | ator com pontuação ≥ `AlertActorScore` (12) | alerta de alta fidelidade (OCSF `class_uid` 2004 + webhook), sem interferir na requisição |
| **Bloquear a requisição** | requisição com pontuação ≥ `BlockRequestScore` (6) | a requisição não chega ao backend; o atacante recebe um 404 genérico |
| **Conter o ator** | ator com pontuação acumulada ≥ `ContainActorScore` (30) na janela | todas as requisições do ator são absorvidas por `ContainMinutes` (15), inclusive as limpas |
| Certeza máxima (já existia) | reuso de Canary Credential | 403 + contenção de IP (`BlockIpOnCanaryReuse`) |

Nas **iscas** (Canary Traps) a deception vence o bloqueio: o atacante recebe a resposta falsa e a credencial
rastreável, e a visita soma pontos ao ator. Um ator **já contido** deixa de receber iscas.

## Como a pontuação é calculada

Por requisição (inspirado no *anomaly scoring* do OWASP CRS):

| Sinal | Pontos |
|---|---:|
| Família de severidade crítica (RCE, SSTI, Log4Shell, desserialização, XXE, web shell, CVE explorada) | 10 |
| Família de severidade alta (SQLi, NoSQLi, SSRF, traversal, LFI, CRLF, LDAP/XPath…) | 6 |
| Família de severidade média (XSS, open redirect, evasão de codificação) | 3 |
| Família de severidade baixa (scanner pelo User-Agent, recon de caminhos, GraphQL) | 1 |
| Cada regra adicional da mesma família | +1 (até +2) |
| Cada família adicional na mesma requisição | +2 |
| Isca tocada | +4 |
| Anomalia do modelo ML / heurística | +3 / +1, **só se houver assinatura ou isca** |
| Sinal de abuso de autenticação/API (Etapa 10: força bruta, JWT forjado, enumeração…) | pela severidade, como uma família (ver [AUTH-ABUSE.md](AUTH-ABUSE.md)) |

Por **ator** (o IP resolvido com segurança): soma das requisições na janela deslizante (`ActorWindowSeconds`, 10 min).

Consequências práticas dos padrões:

- um SQLi típico (`UNION SELECT`, 2 regras) vale 7 e **é bloqueado**;
- um XSS refletido isolado vale 3 e só pontua; quatro deles na janela geram alerta;
- um scanner identificado só pelo User-Agent vale 1 e nunca é bloqueado sozinho;
- uma campanha de 3 a 5 payloads de alta severidade **contém o ator**;
- anomalia sozinha **nunca** pontua. URLs legítimas de alta entropia (tokens OAuth, URLs assinadas) não levam
  ninguém à contenção por acúmulo.

## Silencioso por padrão

Com `Silent = true` (padrão):

- não sai nenhum cabeçalho `X-KestrelWard-*`;
- o bloqueio responde `404 Not Found` **sem corpo**, igual ao 404 padrão do ASP.NET Core;
- o alerta vai **fora de banda**: evento OCSF Detection Finding (`class_uid` 2004, `category_uid` 2) e, se
  configurado, um webhook assinado.

O atacante vê "recurso inexistente" e não sabe se foi detectado. Isso tira dele o sinal para trocar de técnica.

Outros estilos (`BlockStyle`): `Forbidden` (403 explícito) e `Deceive` (`200 {}`, que confunde a inferência
*blind/boolean*; cuidado com clientes legítimos que tratam 200 como sucesso).

> **Limite honesto:** atrás do Gateway, o 404 do KestrelWard pode diferir do 404 do backend (corpo, cabeçalhos).
> Um atacante atento consegue notar a diferença. O silêncio dificulta, mas não torna a defesa invisível.

## Alertas de alta fidelidade

- **Deduplicados por ator e nível:** uma campanha que é bloqueada e depois contida gera **2 alertas**, não um por requisição.
- **Teto global** (`MaxAlertsPerMinute`, 60) contra a inundação do SOC (um atacante pode tentar "cegar" o time com ruído).
- **Freio aberto** gera um alerta crítico próprio (`KW-RESPONSE-CONTAINMENT-CIRCUIT-OPEN`).
- **Webhook** (`AlertWebhookUrl`): POST do JSON OCSF, com `X-KestrelWard-Timestamp` e
  `X-KestrelWard-Signature: sha256=HMAC(segredo, timestamp + "." + corpo)`. Fila limitada, 3 tentativas e nunca no hot-path.
  O receptor deve validar a assinatura e rejeitar timestamps antigos (replay).
- Destinos próprios: implemente `IHighFidelityAlertSink` e registre-o após `AddKestrelWard` (todos recebem cada alerta).

No Cloud Run, os eventos 2004 já vão para o Cloud Logging pelo stdout. Um alerta de log (`jsonPayload.class_uid=2004`)
leva ao canal do SOC sem código extra.

## A resposta não pode virar arma

| Abuso | Proteção |
|---|---|
| Forjar `X-Forwarded-For` para conter uma vítima | a identidade é o IP de conexão; o XFF só vale com `TrustForwardedForHeader` atrás de proxy declarado. **Provado** (teste e E2E). |
| Rodar IPs para conter em massa e derrubar o próprio serviço | freio de emergência: no máximo `MaxContainmentsPerMinute` (30) contenções novas/min; acima disso só bloqueia requisições e alerta |
| Encher a memória | no máximo `MaxContainedActors` (5.000) contidos e `MaxTrackedActors` (50.000) rastreados, com poda dos ociosos |
| Inundar o log com um ator contido | no máximo 1 evento por ator por minuto, com `suppressed_hits` |
| Falso-positivo contendo um cliente | `AllowlistCidrs`, `MonitorOnlyFamilies`, TTL automático, `IActiveResponseEngine.Release(ip)` e o modo Monitor para medir antes |

## Pré-requisito: o IP real do cliente

A contenção é tão confiável quanto o IP que a aplicação enxerga. O KestrelWard ignora `X-Forwarded-For` por padrão, mas
usa `Connection.RemoteIpAddress`, que o `UseForwardedHeaders()` do host **reescreve**. Se o host aceitar mais saltos do
que existem de fato, o atacante volta a escolher o próprio IP.

Exemplo real, encontrado no ERP verb-gerencia durante esta etapa: Cloud Run com `run.app` direto e `ForwardLimit = 2`
fazia `X-Forwarded-For: 192.0.2.66` virar o IP do atacante. Em Enforce, isso deixaria o atacante conter **outro** usuário
(e já burlava o rate limit de login por IP). A regra:

| Topologia | `ForwardLimit` |
|---|---:|
| Cloud Run, `run.app` direto ou domain mapping | 1 |
| Global External HTTPS Load Balancer → Cloud Run | 2 |
| Seu próprio proxy (nginx/YARP) → app | 1, com `KnownProxies` apontando para o proxy |

Teste depois do deploy: envie `X-Forwarded-For: 192.0.2.66` e confira se o `src_endpoint.ip` do OCSF é o seu IP real.
A técnica `xff_spoof` do Adversary faz exatamente isso, e o `response_proof.py` reprova se o ataque for atribuído ao IP isca.

## Configuração

```json
"KestrelWard": {
  "Response": {
    "Enabled": true,
    "Mode": "Monitor",
    "Silent": true,
    "BlockStyle": "NotFound",
    "BlockRequestScore": 6,
    "AlertActorScore": 12,
    "ContainActorScore": 30,
    "ActorWindowSeconds": 600,
    "ContainMinutes": 15,
    "MaxContainmentsPerMinute": 30,
    "MaxContainedActors": 5000,
    "AllowlistCidrs": [ "10.0.0.0/8" ],
    "MonitorOnlyFamilies": [ "KW-SIG-RECON" ],
    "MaxAlertsPerMinute": 60,
    "AlertWebhookUrl": "https://soc.exemplo/hook"
  }
}
```

`AlertWebhookSecret` **nunca** vai para o `appsettings.json`: use user-secrets, variável de ambiente
(`KestrelWard__Response__AlertWebhookSecret`) ou Secret Manager. `DetectionMode = AuditOnly` força o motor para Monitor.
Um CIDR inválido na allowlist **derruba o startup** (fail-fast).

### Caminho recomendado para ligar o Enforce

1. Suba em **Monitor** (padrão) com `LogAllRequests` ligado por alguns dias de tráfego real.
2. Procure `response.action` em `block_request` e `contain_actor` no OCSF. Cada um é um bloqueio que **teria**
   acontecido. Investigue os de IPs conhecidos (clientes, monitoração).
3. Ajuste: allowlist para monitoração, `MonitorOnlyFamilies` para famílias ruidosas no seu domínio, `DisabledSignatureRules`.
4. Ligue `Mode = Enforce`. Mantenha o alerta de log no `class_uid` 2004.

## Telemetria OCSF

Bloco novo `response` em todo evento com decisão:

```json
"response": {
  "mode": "enforce", "action": "contain_actor", "enforced": true,
  "request_score": 17, "actor_score": 36,
  "reasons": ["KW-SIG-TRAVERSAL:sev4", "KW-SIG-FILE:sev4", "multi_family:2", "request_score>=6", "actor_score>=30"],
  "contained_until": "2026-12-22T15:20:11.0000000+00:00",
  "circuit_open": false, "silent": true, "suppressed_hits": 0
}
```

`action` do evento: `Blocked` (aplicado), `WouldBlock` (Monitor ou allowlist) ou `Allowed`.

## Prova (Adversary)

Técnicas novas no grant Ed25519:

- `response_campaign`: 8 payloads inertes de famílias de alta severidade, do mesmo ator, seguidos de uma requisição limpa.
- `xff_spoof`: as sondas levam `X-Forwarded-For` forjado com um IP de **documentação** (RFC 5737); o Adversary recusa IPs reais.

```bash
python tools/KestrelWard.Adversary/scope_grant.py issue --subject red-team --target <host-sec> \
  --technique health_probe --technique response_campaign --technique xff_spoof \
  --engagement-id eng-etapa9 --max-requests 30 --out grant.json
python tools/KestrelWard.Adversary/adversary.py --mode agent --target https://<host-sec> --grant grant.json \
  --max-steps 20 --json-out agente.json
python tools/KestrelWard.Adversary/response_proof.py --ocsf ocsf-export.jsonl --engagement-id eng-etapa9 \
  --agent-json agente.json --require-enforce --out-md docs/provas/etapa9-sec.md
```

> Rode a prova de **detecção** da Etapa 8 (`signature_probe`) com o defensor em **Monitor** ou num engajamento
> separado: em Enforce, o ator é contido nas primeiras sondas e as seguintes não viram eventos individuais.

**Resultado local** ([`docs/provas/etapa9-resposta-e2e-local.md`](provas/etapa9-resposta-e2e-local.md)), com o Gateway em Enforce:
primeira sonda (SQLi) bloqueada, ator **contido na 3ª sonda em 0,87 s**, **0** requisições do ator contido no backend,
**0** eventos atribuídos ao IP forjado e **2** alertas. O atacante viu só `404`, inclusive na requisição limpa.

Testes automatizados (a cada build): 24 unitários do motor e 9 ponta-a-ponta (`TestServer`), incluindo o corpus
benigno (247 requisições do mesmo ator em Enforce: **0** bloqueios, contenções ou alertas) e o corpus do Adversary
como campanha (48/48 sondas barradas, contenção na 5ª).

## Limites (o que este motor NÃO faz)

- **Estado por réplica.** Com várias instâncias (Cloud Run), cada uma pontua e contém sozinha. Um atacante que cai em
  instâncias diferentes demora mais para ser contido. Compartilhar a contenção via `KestrelWard.Deception.Sql` é a evolução planejada.
- **Ator = IP.** Atacante atrás de NAT/CGNAT compartilha o IP com inocentes (contenção com TTL curto e allowlist mitigam).
  Atacante que troca de IP a cada requisição escapa da contenção, mas não do bloqueio por requisição. Identidade por
  sessão/fingerprint entra com a Etapa 10 (abuso de autenticação/API).
- **Campanha lenta.** Sondas espaçadas além da janela não acumulam: são barradas uma a uma (as de severidade ≥ alta), mas
  o ator não é contido. Esse comportamento é medido em teste e assumido como limite.
- **Só URL, query e User-Agent.** Payload no corpo não é visto (Etapa 17).
- **Não isola o workload.** Conter o ator na borda não limpa um servidor já comprometido. Para isso existe, desde a
  0.12.0, o `KestrelWard.Responder` fora de banda (ver [WORKLOAD-CONTAINMENT.md](WORKLOAD-CONTAINMENT.md)); o motor
  daqui só soma a evidência de web shell na pontuação do ator.
