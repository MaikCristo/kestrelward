# ADR 022 — Inspeção de upload (monitor-only): extensão, dupla extensão, magic bytes e tamanho

- Status: aceito
- Data: 2026-12-24
- Etapa: 17 (branch `KestrelWard-123322`)

## Contexto

O pente-fino Purple Team deixou a linha "Upload malicioso" em 🟡: o motor já detecta o **hit pós-upload** de um web
shell (`a05-webshell`, Etapa 11), mas **não olhava o conteúdo do upload** em si. Faltava o sinal no momento do envio —
um arquivo com extensão de script de servidor, com dupla extensão, ou um executável disfarçado de imagem.

A borda **não** pode decidir sozinha se um upload é válido: ela não conhece a política do app (quais tipos ele aceita,
para onde grava, se executa). Logo isto é **visibilidade**, não bloqueio — e não é um antivírus.

## Decisão

1. **`UploadInspector`** (estático): em `multipart/form-data`, parseia as partes com `MultipartReader` e, para cada
   parte de arquivo, checa:
   - **Extensão perigosa** (`KW-UPLOAD-DANGEROUS-EXT`): extensão final na lista configurável `DangerousUploadExtensions`
     (scripts de servidor, executáveis, conteúdo ativo HTML/SVG).
   - **Dupla extensão** (`KW-UPLOAD-DOUBLE-EXT`): extensão perigosa fora da posição final (`nota.php.jpg`) — bypass
     clássico de upload que explora má configuração do servidor.
   - **Conteúdo executável/ativo** pelos **magic bytes** dos primeiros 64 bytes: `KW-UPLOAD-EXECUTABLE-CONTENT` (PE `MZ`,
     ELF, Mach-O, classe Java, shebang `#!`, `<?php`) e `KW-UPLOAD-ACTIVE-CONTENT` (HTML/SVG com `<script>`/`<svg>`/
     `<html>`/`<!doctype html>`, vetor de XSS armazenado) — pega o executável renomeado para `.png`.
   - **Tamanho** (`KW-UPLOAD-OVERSIZE`): corpo acima de `MaxUploadBytes`.

2. **Opt-in e monitor-only** (`UploadInspectionEnabled`, padrão `false`): os achados vão para o campo OCSF
   `upload_findings` e **nunca** entram na decisão de bloqueio. Carregam **só o código** — nunca o nome do arquivo (que
   pode conter PII) nem o conteúdo.

3. **Custo com teto.** Só lê os primeiros 64 bytes de cada parte (não o arquivo inteiro), limita o número de partes
   (`MaxUploadPartsInspected`) e **não parseia** corpos acima de `MaxUploadBytes` (marca `KW-UPLOAD-OVERSIZE` e para).
   Sem `Content-Length`, não inspeciona (não dá para limitar o custo com segurança). Usa `EnableBuffering` + rebobina o
   corpo, então o backend ainda relê o upload (provado em integração lendo `Request.Form.Files`).

4. **API puramente aditiva** (opções com default seguro + campo OCSF novo) → `verb` inalterado.

## Honestidade / limites

- **Não é antivírus nem prova de segurança.** Magic bytes e extensão são heurística: formatos de container (ZIP/OOXML)
  são ambíguos e um polyglot pode escapar. Detecta os casos clássicos (web shell, executável disfarçado, SVG/HTML com
  script), não garante que o upload é seguro. A verificação definitiva (AV, sandbox, reescrita de nome, storage sem
  execução) é do app/pipeline.
- **A borda não decide a política.** Por isso é monitor-only: bloquear um `.svg` legítimo (ou um `.php` que o app nunca
  executa) seria presumir a política do cliente. O operador liga o enforce no próprio app, com o sinal como insumo.

## Alternativas consideradas

- **Bloquear uploads perigosos na borda**: rejeitado — a borda não conhece a política de upload; falso positivo alto.
  Fica monitor-only, coerente com a postura "monitorar por padrão" escolhida para a Etapa 17.
- **Ler o arquivo inteiro para checar tamanho exato por parte / varrer todo o conteúdo**: rejeitado por custo/memória;
  checa tamanho pelo `Content-Length` e conteúdo só pelos primeiros bytes.
- **Família de assinaturas YAML com `target: body`**: rejeitado para isto — extensão/magic/tamanho são checagens
  estruturais sobre as partes multipart, não casamento de texto; um inspector dedicado é mais claro e barato.

## Consequências

- `+1` inspector (`UploadInspector`) e `+1` campo OCSF (`upload_findings`); `+4` opções em `KestrelWardOptions`; `+16`
  testes (359 no total), validados sob o runtime **.NET 8 real**.
- O SOC passa a ver o upload perigoso **no envio**, correlacionável com o hit pós-upload (`a05-webshell`) na kill-chain.
