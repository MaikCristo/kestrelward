# ADR 003 — Escolha da Linguagem do Motor (.NET) e Critérios para Reavaliar Go/Rust

- **Status:** Aceito
- **Data:** 2026-12-19
- **Ticket:** KestrelWard-123302
- **Autores:** KestrelWard Core Security Architecture

## Contexto

Levantou-se a questão legítima de se **.NET** é a melhor linguagem para o "motor cérebro"
do KestrelWard (deception, canary, contenção, telemetria, inferência ML), ou se valeria
reescrevê-lo no futuro em linguagens tidas como mais rápidas/robustas (ex.: **Go**, **Rust**).

Esta ADR registra a decisão e, principalmente, **os gatilhos objetivos** que justificariam
reavaliá-la — para que a decisão futura seja guiada por dado medido, não por especulação.

### O que o hot-path realmente faz

Casamento de regras (YAML/regex), verificação de token isca por prefixo, lookup de IP
contido (em cache de memória) e inferência ONNX. Nenhuma dessas operações é *CPU-bound*
num grau em que Go/Rust superariam .NET de forma perceptível para a carga atual.

Fatos técnicos que ancoram a decisão:

1. **Kestrel + YARP estão entre os stacks web mais rápidos que existem**, competindo de
   igual para igual com Go em benchmarks de carga. A linguagem escolhida não é "lenta".
2. **O ONNX Runtime já é nativo (C++) por baixo**, independente da linguagem hospedeira.
   Reescrever o host em Rust/Go **não** acelera a inferência.
3. O hot-path já segue a regra do `CLAUDE.md` (zero I/O síncrono; telemetria via `Channel`).
   O que domina latência é I/O bloqueante, não a linguagem — e isso já foi resolvido.
4. **Segurança de memória não é diferencial decisivo aqui:** .NET já é *memory-safe*, assim
   como Go e o subconjunto seguro de Rust. O risco estaria em C/C++, que não é usado.

## Decisão

1. **O motor permanece em .NET 8 (LTS)** por tempo indeterminado. Não há reescrita planejada.
2. **Não reescrever a lógica em múltiplas linguagens.** Para suporte multi-linguagem
   (Java, Node, Python, Go, Angular), usa-se o **Gateway/Sidecar YARP** (já existente,
   agnóstico) ou, quando necessário contexto in-process, **adaptadores finos** que falam um
   contrato estável (OCSF + endpoint de decisão) — **um cérebro, muitos clientes finos**.
3. **Ganhos de runtime são buscados primeiro dentro do .NET** (ex.: **Native AOT** para
   reduzir cold start e footprint) antes de cogitar troca de linguagem.
4. **Saída arquitetural preservada:** como o sistema já é desacoplado por contratos (OCSF,
   regras YAML, `ICanaryStateStore`, endpoint de decisão), um componente específico pode
   ser trocado por Go/Rust/WASM no futuro **sem reescrever o resto**.

## Gatilhos para reavaliar (decisão por dado, não especulação)

Só reconsiderar Go/Rust quando **um** destes for **medido** (não antes):

1. A latência **p99** adicionada pelo KestrelWard estourar o orçamento definido, **e** o
   profiling apontar o host .NET como causa — não I/O nem o backend protegido.
2. O **cold start** no Cloud Run virar problema real **e** o Native AOT do .NET não resolver.
3. O **custo de memória por réplica** passar a dominar a conta de infraestrutura.

## Onde uma linguagem nativa se encaixaria (como complemento, não substituição)

Caso válido no futuro, puxado por demanda real de cliente: um **filtro inline ultraleve**
(plugin **WASM/Rust para Envoy** ou **sidecar Go** mínimo) para ambientes que não querem
rodar um processo .NET. Nesse desenho, o **cérebro de decisão continua em .NET**; o filtro
apenas aplica o veredito recebido via contrato. Seria uma Etapa própria, não uma reescrita.

## Consequências

- **Positivas:** evita o *second-system trap* e a otimização prematura; preserva a suíte de
  testes, o empacotamento NuGet, o YARP e os bindings ONNX; mantém a velocidade de
  desenvolvimento alta na fase de busca de encaixe de mercado.
- **Trade-offs:** abre-se mão de ganhos marginais de footprint/cauda de latência que Go/Rust
  trariam — ganhos hoje não mensuráveis por ausência de carga, e parcialmente capturáveis via
  Native AOT.
- **Revisão:** reavaliar esta ADR quando qualquer gatilho acima for atingido, ou quando um
  cliente exigir o filtro inline nativo descrito acima.
