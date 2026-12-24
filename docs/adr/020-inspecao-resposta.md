# ADR 020 — Inspeção de resposta (alerta-apenas): stack-trace, segredo, CORS e versão

- Status: aceito
- Data: 2026-12-23
- Etapa: 17 (branch `KestrelWard-123322`)

## Contexto

O pente-fino Purple Team apontou duas lacunas na categoria "Exposição": **vazamento de stack-trace/segredo** no corpo
de erro e **CORS/headers mal configurados** saindo para o cliente. Até aqui o motor só olhava a requisição (URL, UA e,
na Etapa 17, o corpo). Faltava olhar o que **sai**.

O desafio é fazê-lo sem buffering da resposta inteira (risco de memória e de quebrar streaming) e sem nunca alterar a
resposta já gerada pelo backend.

## Decisão

1. **`ResponseCaptureStream`**: um stream que **repassa tudo** ao stream real (o cliente recebe a resposta inalterada)
   e, em paralelo, **captura só os primeiros N bytes** (`MaxResponseInspectionBytes`, 32 KiB) para inspeção. O
   excedente passa direto — **não** se bufferiza a resposta inteira.
2. **`ResponseLeakInspector`** (estático): marcadores literais de stack-trace/erro interno (.NET/Java/Python/Node/SGBD)
   + regex de **alta precisão** para formatos de segredo (AWS/Google/GitHub/Slack, chave privada, JWT, string de
   conexão) + checagem de cabeçalhos (CORS curinga com credenciais; `Server`/`X-Powered-By`/`X-AspNet*` com versão).
3. **Opt-in** (`ResponseInspectionEnabled`, padrão `false`) e **alerta-apenas**: os achados vão para o campo OCSF
   `response_findings`; a resposta **nunca** é alterada nem bloqueada (ela já foi gerada). Carrega só o **código** do
   achado — nunca o segredo ou o texto casado.
4. **API aditiva** (opções com default seguro + campo OCSF novo) → `verb` inalterado.

## Alternativas consideradas

- **Bufferizar a resposta inteira (MemoryStream):** rejeitada — estoura memória em respostas grandes e quebra
  streaming/SSE. Capturar os primeiros N bytes basta para pegar stack-traces (que aparecem no início de páginas de
  erro) e é barato; documentamos honestamente que vazamentos no fim de respostas grandes podem escapar.
- **Reescrever/sanitizar a resposta (remover o stack-trace):** rejeitada por ora. Alterar a resposta na borda é
  arriscado (corromper JSON, quebrar contrato do cliente) e esconde o bug em vez de corrigi-lo. A postura honesta é
  **alertar o operador** para corrigir a origem. Reescrita poderia vir depois, explicitamente opt-in.
- **Bloquear a resposta (500 genérico):** rejeitada — a resposta já começou a ser enviada; e bloquear retroativamente
  quebraria requisições legítimas. Fora do escopo alerta-apenas.

## Consequências

- Custo: um wrapper de stream e a inspeção dos primeiros N bytes + cabeçalhos, só quando ligado.
- O `Core` muda → **bump de versão do pacote** e reteste do `verb` (feito ao fim da etapa).
- Regex de segredo em NonBacktracking → validação sob o runtime **.NET 8 real** (lição da CI). 327/327 sob .NET 8.0.34
  e .NET 10.
- Recall limitado e alta precisão por desenho: não substitui gestão de segredos nem revisão de código.
