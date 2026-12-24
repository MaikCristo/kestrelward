"""
KestrelWard.Adversary: campanha Red de RUNTIME (Etapa 18).

Simula o que um sensor in-workload (Falco/Tetragon) reportaria durante a pós-exploração: shell no contêiner, leitura de
segredo montado, conexão ao serviço de metadados, escape. O Red aqui **não executa nada** nem toca a rede: produz os
EVENTOS SINTÉTICOS que o sensor emitiria (`runtime_corpus.json`), o mesmo corpus que o teste .NET
`RuntimePurpleTeamTests` passa pelo caminho real (parser → monitor → emissor assinado → Responder).

Honestidade: isto prova o caminho do KestrelWard a partir do evento. NÃO prova que o Falco/Tetragon detectaria o ataque;
isso exige um cluster de laboratório com o sensor instalado.

Uso (gera um JSONL por sensor, para alimentar um endpoint de ingestão de laboratório):
    python runtime_campaign.py --out-dir saida/
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

DEFAULT_CORPUS_PATH = Path(__file__).with_name("runtime_corpus.json")
SENSORS: tuple[str, ...] = ("falco", "tetragon")
OUTCOMES: tuple[str, ...] = ("pending_approval", "alert_only", "filtered")
SIGNAL_PREFIX = "KW-RUNTIME-"


@dataclass(frozen=True)
class RuntimeEvent:
    """Um evento sintético de sensor e o que o defensor deve fazer com ele."""

    event_id: str
    sensor: str
    technique: str
    event: dict
    expected_outcome: str
    #: Sinal `KW-RUNTIME-*` esperado; None quando o evento é benigno e deve ser filtrado.
    expected_signal: str | None = None


@dataclass(frozen=True)
class RuntimeCorpus:
    events: tuple[RuntimeEvent, ...]
    #: Valores sintéticos plantados nos eventos que nunca podem aparecer na telemetria do defensor.
    privacy_canaries: tuple[str, ...]


def load_corpus(path: Path | str = DEFAULT_CORPUS_PATH) -> RuntimeCorpus:
    """Carrega e valida o corpus; falha se um caso estiver malformado, para a prova não passar por omissão."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    events: list[RuntimeEvent] = []
    seen: set[str] = set()
    for raw in data["events"]:
        ev = RuntimeEvent(
            event_id=raw["id"],
            sensor=raw["sensor"],
            technique=raw["technique"],
            event=raw["event"],
            expected_outcome=raw["expected_outcome"],
            expected_signal=raw["expected_signal"],
        )
        if ev.event_id in seen:
            raise ValueError(f"id de evento duplicado no corpus: {ev.event_id}")
        if ev.sensor not in SENSORS:
            raise ValueError(f"evento {ev.event_id}: sensor desconhecido '{ev.sensor}'")
        if ev.expected_outcome not in OUTCOMES:
            raise ValueError(f"evento {ev.event_id}: resultado esperado desconhecido '{ev.expected_outcome}'")
        if ev.expected_outcome == "filtered":
            if ev.expected_signal is not None:
                raise ValueError(f"evento {ev.event_id}: evento filtrado não gera sinal")
        elif not (ev.expected_signal or "").startswith(SIGNAL_PREFIX):
            raise ValueError(f"evento {ev.event_id}: falta o sinal {SIGNAL_PREFIX}* esperado")
        seen.add(ev.event_id)
        events.append(ev)
    if not events:
        raise ValueError("corpus de runtime vazio")
    return RuntimeCorpus(tuple(events), tuple(data["privacy_canaries"]))


def write_sensor_streams(corpus: RuntimeCorpus, out_dir: Path) -> dict[str, Path]:
    """Grava um JSONL por sensor, no formato que o próprio sensor exportaria."""
    out_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    for sensor in SENSORS:
        path = out_dir / f"{sensor}-events.jsonl"
        lines = [json.dumps(e.event, ensure_ascii=False) for e in corpus.events if e.sensor == sensor]
        path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
        paths[sensor] = path
    return paths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Eventos sintéticos de runtime (Etapa 18). Não executa nada.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS_PATH)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args(argv)

    corpus = load_corpus(args.corpus)
    for sensor, path in write_sensor_streams(corpus, args.out_dir).items():
        print(f"[runtime] {sensor}: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
