# ADR 013 — Contenção de workload por um Responder fora de banda

- **Status:** Aceito
- **Data:** 2026-12-22
- **Ticket:** KestrelWard-123316 (Etapa 11)
- **Relacionadas:** ADR 011 (resposta graduada), ADR 012 (abuso de autenticação/API)

## Contexto

Os motores das Etapas 9 e 10 contêm o **ator** na borda. Isso não ajuda quando a evidência diz que o atacante **já
está dentro**: uma web shell respondendo, uma credencial isca reusada de um IP interno, o próprio app chamando o
serviço de metadados ou mandando para fora uma isca plantada. Nesse ponto quem precisa ser contido é o **workload**.

Isolar um workload exige permissão na plataforma (Cloud Run, Kubernetes, Docker). Dar essa permissão ao app protegido
seria o pior desenho possível: o app é justamente o que pode estar comprometido.

## Decisão

1. **O app emite, o Responder decide e executa.** `KestrelWard.Core` só detecta a evidência e envia um pedido de
   contenção assinado. O `KestrelWard.Responder` é um serviço separado, com conta de serviço própria e privilégio mínimo,
   e é o único com permissão na plataforma.
2. **ECDSA P-256 (ES256), não Ed25519.** O roadmap previa Ed25519, a mesma base dos grants da Etapa 3. Só que o .NET 8
   não tem Ed25519 nativo, e a única saída seria uma dependência criptográfica de terceiros no pacote Core. O P-256 é
   nativo (`System.Security.Cryptography.ECDsa`), tem formato fixo (IEEE P1363, 64 bytes) e cobre a mesma propriedade:
   só quem tem a chave privada do emissor consegue pedir contenção. A assinatura cobre **os bytes exatos do corpo**, e o
   cabeçalho só aceita `alg=ES256`, sem negociação, o que fecha a confusão de algoritmo.
3. **O alvo vem da política, nunca do pedido.** O pedido traz `target_kind` (`self` ou `source_ip`) e uma dica de
   instância. O Responder busca o serviço/namespace/prefixo **na política do emissor** e o adaptador confere se a dica
   pertence a ele. Um emissor comprometido consegue no máximo pedir o isolamento de si mesmo, dentro dos tetos.
4. **A severidade vem do catálogo do Responder**, não do número que o pedido declara. Sinal desconhecido é recusado.
5. **Aprovação humana e DryRun por padrão.** O modo automático exige duas chaves: `Approval=Automatic` no Responder e
   `AllowAutomatic=true` no emissor. Valem ainda o teto por hora, a regra "nunca a última réplica saudável", a
   expiração dos pendentes e o freio de emergência.
6. **Desfazer nunca sobrescreve um humano.** O plano guarda o estado anterior; no rollback (TTL ou `release`) o
   adaptador confere se a plataforma ainda está como o Responder deixou. Se não estiver, não mexe e marca
   `ReleaseSkippedDrift`.
7. **Auditoria encadeada por hash.** Cada linha do JSONL carrega o SHA-256 dos bytes exatos da anterior; `verify-audit`
   (e a ferramenta MCP `summarize_containment_audit`) acusam a primeira linha adulterada. Pedidos recusados também são
   auditados, sem corpo nem assinatura.
8. **Cloud Run sem "pausa".** A plataforma não pausa uma revisão; o adaptador tira a revisão do tráfego por um `PATCH`
   que muda **só** `traffic`, com `etag`, e deixa IAM, segredos e logs como passos manuais. Revogar permissões de forma
   automática daria a um Responder comprometido a capacidade de mexer em IAM, o que é inaceitável.

## Consequências

- **Positivas:** comprometer o app não dá acesso à plataforma; pedido forjado, adulterado ou repetido é recusado (a
  prova local mede isso); o humano continua no controle por padrão; tudo é auditável e reversível.
- **Negativas:** um serviço a mais para operar; um Responder só (estado em arquivo, `max-instances=1`); a primeira
  contenção depende de alguém aprovar, o que custa minutos num incidente real.
- **Aberto:** validação contra a API real do Cloud Run no SEC; sinal vindo de Falco/Tetragon; estado compartilhado para
  mais de uma instância do Responder.
