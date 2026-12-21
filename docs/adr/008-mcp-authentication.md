# ADR 008 — Autenticação por Token de Capacidade no Servidor MCP

- **Status:** Aceito
- **Data:** 2026-12-21
- **Ticket:** KestrelWard-123307
- **Autores:** KestrelWard Core Security Architecture

## Contexto

O `KestrelWard.McpServer` expõe, via Model Context Protocol, telemetria de segurança sensível
(eventos OCSF com IPs, caminhos, reuso de Canary Credentials) e uma ação com efeito colateral externo
(`create_jira_security_ticket`). Até aqui **não havia controle de acesso**: qualquer cliente MCP
conectado lia a telemetria e podia disparar ações. Para um servidor de SOC, isso é inaceitável assim
que o transporte deixa de ser um stdio estritamente local e confiável.

Restrições do contexto:
- O servidor é *stdlib-only* no espírito do projeto (o pacote `mcp` é a única dependência externa).
- A solução precisa ser **testável sem** o pacote `mcp` instalado e **independente do transporte**
  (stdio hoje; HTTP/SSE amanhã), evitando acoplar a APIs de auth específicas e voláteis do SDK.
- `stdout` é reservado ao protocolo MCP (stdio) — qualquer log/auditoria vai para `stderr`.

## Decisão

1. **Token de capacidade por chamada + escopos.** Cada ferramenta recebe `auth_token` e declara o
   escopo exigido (`read` ou `write`). Um `McpAuthenticator` resolve o token em um principal
   (`operator` → read+write; `readonly` → read) e autoriza o escopo. Modelo stateless, transporte-
   agnóstico e trivialmente testável (as ferramentas são funções Python puras).
2. **Secure-by-default (fail-closed).** Sem token configurado e sem opt-in inseguro, o servidor entra
   em modo `locked` e **nega todas** as ferramentas. O modo é anunciado no startup.
3. **Menor privilégio.** Um token somente-leitura não consegue a ação de escrita (abrir ticket no
   Jira). A verificação ocorre **antes** de ler dados ou preparar qualquer efeito; negação retorna
   `{"status":"unauthorized"}` sem vazar telemetria.
4. **Comparação em tempo constante** (`hmac.compare_digest`) — sem oráculo de timing sobre o token.
5. **Auditoria sem segredo.** Cada decisão é registrada em `stderr` com o **fingerprint** SHA-256
   truncado do token (`token_fp`), nunca o token em claro, junto de `tool`, `scope`, `granted`,
   `principal` e `reason`.
6. **Modo inseguro explícito e ruidoso.** `KESTRELWARD_MCP_ALLOW_INSECURE=1` só tem efeito quando
   nenhum token está configurado, e é marcado como `principal=insecure` em cada decisão e avisado no
   startup — para desenvolvimento local, nunca em rede.

## Consequências

- **Positivas:** fecha o acesso aberto; separa leitura de escrita (menor privilégio); não vaza o token
  em logs; funciona com stdio e futuros transportes; totalmente coberto por testes sem depender do
  pacote `mcp`.
- **Trade-offs:** o token trafega como argumento da ferramenta (adequado ao modelo de capacidade do
  MCP); a custódia/rotação do token é responsabilidade do operador; escopos são grosseiros (read/write)
  — suficiente para a superfície atual.
- **Compatibilidade:** `KestrelWard.Core` inalterado (`0.6.0`); mudança restrita ao ferramental Python.
- **Evolução futura:** quando o servidor for exposto via HTTP/SSE, mapear o `auth_token` para um
  cabeçalho `Authorization: Bearer`; considerar tokens assinados/expiráveis (reuso do Ed25519 da
  Etapa 3) e escopos mais finos por ferramenta.
