# ADR 006 — Ciclo de Validação de Regras de Cyber Deception

- **Status:** Aceito (v0.5.0)
- **Data:** 2026-12-21
- **Ticket:** KestrelWard-123305
- **Autores:** KestrelWard Core Security Architecture

## Contexto

As Canary Traps são declaradas em YAML (`rules/attack-patterns/*.yaml`) e carregadas pelo
`YamlCanaryRuleProvider`. Isso dá agilidade ao Blue Team, mas também cria uma classe de falhas
**silenciosas**: uma regra pode parecer correta e, ainda assim, não cumprir seu papel. Exemplos reais:

- `response_body` sem o placeholder `{{CANARY_TOKEN}}` → a isca responde de forma crível, mas **não**
  emite uma Canary Credential rastreável. O reuso jamais será bloqueado (a defesa ativa 403 quebra para
  aquela rota) — e ninguém percebe até um incidente.
- Uma regra cujos caminhos já são capturados por outra regra anterior (**sombreamento**) nunca é
  alcançada — falsa sensação de cobertura.
- Caminho sem `/` inicial, curinga em posição não suportada, `status_code` não-2xx (isca menos crível),
  `severity_id`/`mitre_attack_id` inválidos.

Faltava um **ciclo de validação**: autor → valida → feedback, tanto em CI quanto no deploy.

## Decisão

1. **Validador autoritativo no Core** (`CanaryRuleValidator : ICanaryRuleValidator`), que produz um
   `RuleValidationReport` estruturado com achados tipados (`Error`/`Warning`) e **códigos estáveis**
   (`KW-RULEVAL-*`). É a fonte de verdade porque roda no mesmo runtime que aplica as regras.
2. **Reuso do motor de correspondência.** A detecção de sombreamento usa o próprio
   `YamlCanaryRuleProvider.Match`, garantindo que a validação reflita o comportamento real do middleware
   (Single Source of Truth — sem reimplementar o matcher).
3. **`KW-RULEVAL-NO-CANARY` é erro, não aviso.** A ausência de `{{CANARY_TOKEN}}` compromete o
   mecanismo central (deception → emissão de credencial isca → bloqueio de reuso). É a checagem que
   amarra a regra de deception à regra de enforcement.
4. **Validação no startup, fail-fast opcional.** `RuleValidationStartupService` (IHostedService) valida
   uma vez no boot e loga os achados. `ValidateRulesOnStartup` (padrão `true`) liga/desliga; por padrão
   **apenas loga** (prioriza disponibilidade). `ThrowOnInvalidRulesAtStartup` (padrão `false`) permite
   **abortar o deploy** quando há erros — escolha explícita do operador. Nenhum I/O no hot-path HTTP.
5. **Lint de pré-voo na CLI (`validate-rules`).** Um atalho leve em Python para CI/pré-deploy, que
   **complementa, não substitui** o validador do Core. Usa PyYAML se presente; caso contrário, orienta o
   usuário a confiar no validador autoritativo do startup. Aceita-se a pequena duplicação de um
   subconjunto de checagens em troca de um gate de CI rápido sem subir o .NET.

## Consequências

- **Positivas:** erros de configuração que quebram a deception deixam de ser silenciosos; feedback no CI
  (exit code) e no boot (log/fail-fast); a checagem de sombreamento previne cobertura ilusória; um teste
  garante que o catálogo embarcado valida sem erros (regressão).
- **Trade-offs:** o lint da CLI reimplementa um subconjunto das checagens (risco de leve drift) — mitigado
  marcando-o como não-autoritativo e mantendo o Core como fonte de verdade; o PyYAML é dependência
  opcional da CLI (o Adversary continua *stdlib-only*).
- **Compatibilidade:** `AddKestrelWard` + `UseKestrelWard` inalterados; a validação liga por padrão mas é
  não-bloqueante, então nenhum consumidor existente quebra. Pacote `KestrelWard.Core` em `0.5.0`.
- **Evolução futura:** validação dinâmica (viva) — usar o agente autônomo da Etapa 3 (escopo assinado)
  para confirmar, contra um alvo real, que cada regra de fato engana e tem seu canary bloqueado,
  fechando também a metade *comportamental* do ciclo.
