# ADR 005 — Escopo Assinado (Ed25519) como 4ª Trava + Laço de Agente Plugável

- **Status:** Aceito
- **Data:** 2026-12-21
- **Ticket:** KestrelWard-123304
- **Autores:** KestrelWard Core Security Architecture

## Contexto

O `KestrelWard.Adversary` deixa de ser um script linear de 4 cenários e passa a ter um **laço
autônomo** (Perceptor → Planner → Executor). Autonomia aumenta a capacidade ofensiva da ferramenta
— e, portanto, o risco de uso fora do escopo autorizado. As 3 travas originais governam *como* o
agente se comporta (allowlist + DNS rebinding, rate limit, kill-switch), mas nenhuma delas é uma
**autorização explícita, limitada no tempo e verificável** de *que* aquele agente pode agir.

Além disso, o ADR 004 levantou a possibilidade de migrar o rótulo de engajamento (HMAC simétrico)
para assinatura assimétrica. É preciso decidir se Ed25519 **substitui** o HMAC ou o **complementa**.

## Decisão

### 1. Autorização de escopo assinada (Ed25519) como 4ª trava obrigatória no modo autônomo

Um **grant** assinado (`scope_grant.py`) delimita, de forma criptograficamente verificável:
alvos (hosts), técnicas permitidas, janela temporal (`not_before`/`not_after`) e **orçamento de
requisições** (`max_requests`). No **modo `agent`**, o `ScopeGuard` recusa qualquer ação sem um grant
válido (fail-closed). A trava é **aditiva**: as travas 1–3 continuam valendo em cada requisição.

### 2. Assimétrico por separação de privilégio

- O **emissor** (líder de segurança) detém a **semente privada** de 32 bytes e assina grants offline.
  A semente nunca vive no host do agente (lida apenas da env `KESTRELWARD_SCOPE_SIGNING_SEED` na CLI do emissor).
- O **host do agente** possui apenas a **chave pública**. Com ela só consegue *verificar* — jamais
  *forjar* a própria autorização. (Com o HMAC simétrico da Etapa 2, quem verifica também poderia assinar.)

### 3. Ed25519 **complementa**, não substitui, o HMAC da Etapa 2 (defesa em profundidade)

São **duas camadas com propósitos distintos**:

| Camada | Mecanismo | Frequência | Quem verifica | Papel |
|---|---|---|---|---|
| **Autorização** | Ed25519 (grant) | 1 por engajamento | o **agente** (4ª trava) | decide *se/o que* pode agir |
| **Rotulagem** | HMAC (token por requisição) | toda requisição | o **defensor** | ground-truth do dataset (telemetria) |

O `engagement_id` do grant passa a ser, por padrão, o `engagement_id` do rótulo HMAC — assim o
ground-truth do dataset corresponde exatamente à autorização assinada. A invariante da Etapa 2
permanece: **o rótulo nunca altera a defesa**.

### 4. Ed25519 em Python puro (stdlib-only)

Para que a 4ª trava seja **obrigatória** (e não some quando a lib `cryptography` não está instalada),
a verificação Ed25519 é implementada em Python puro (RFC 8032, `ed25519_pure.py`), sem dependências
externas — coerente com o princípio *zero-dependência* do Adversary. A correção é validada por
vetor conhecido e por **interop com a biblioteca `cryptography`** quando presente (`test_ed25519.py`).
*Caveat documentado:* a implementação de referência não é de tempo constante; é adequada a
assinatura/verificação de baixa frequência e offline, não a operações de alto volume com segredo exposto.

### 5. Planner plugável, padrão determinístico e offline

O laço separa percepção, planejamento e execução. `Planner` é uma `Protocol`; o padrão
`HeuristicPlanner` é **determinístico e sem LLM**, reproduzindo a validação Purple Team como plano
reativo (para cedo quando o defensor aciona contenção de IP). Um planner baseado em modelo
(Claude/local) poderá ser plugado depois **sem alterar o laço nem as travas** — o Executor sempre
passa pela 4ª trava antes de agir.

## Consequências

- **Positivas:** autonomia introduzida com uma autorização assinada, temporal e orçada; separação de
  privilégio (o host não forja autorização); defesa em profundidade (autorização ⟂ rotulagem); zero
  dependências externas mantidas; correção criptográfica validada por interop.
- **Trade-offs:** operação precisa de um processo de emissão/custódia da semente privada; Ed25519 puro
  é mais lento que libs nativas (irrelevante para o volume de grants) e não é de tempo constante.
- **Compatibilidade:** o modo padrão continua `scenarios` (3 travas, inalterado). O modo `agent` é
  opt-in e exige `--grant` + chave pública. `KestrelWard.Core` não muda (permanece 0.3.0).
- **Evolução futura:** rotação de chave do emissor; múltiplas chaves confiáveis; revogação de grant por
  nonce; e um planner baseado em modelo sob as mesmas travas.
