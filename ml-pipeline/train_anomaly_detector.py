#!/usr/bin/env python3
"""
KestrelWard ML Pipeline — Treinamento de Detector de Anomalias (IsolationForest -> ONNX).

Lê eventos OCSF (.jsonl) emitidos pelo KestrelWard.Core, extrai o vetor numérico de 5 features
(`url_entropy`, `payload_length`, `special_char_ratio`, `requests_per_minute_by_ip`, `is_canary_triggered`),
treina um modelo não-supervisionado `scikit-learn` IsolationForest e exporta para formato ONNX
pronto para inferência de baixa latência em .NET (`Microsoft.ML.OnnxRuntime`).
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path

FEATURE_COLUMNS = [
    "url_entropy",
    "payload_length",
    "special_char_ratio",
    "requests_per_minute_by_ip",
    "is_canary_triggered",
]


def load_feature_matrix(ocsf_path: Path) -> list[list[float]]:
    """Extrai a matriz numérica de features a partir do arquivo OCSF `.jsonl`."""
    rows: list[list[float]] = []
    if not ocsf_path.is_file():
        return rows

    with ocsf_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue

            ml = evt.get("ml_features")
            if not isinstance(ml, dict):
                continue

            rows.append([float(ml.get(col, 0.0)) for col in FEATURE_COLUMNS])
    return rows


def generate_synthetic_baseline(num_normal: int = 250, num_anomalous: int = 25, seed: int = 42) -> list[list[float]]:
    """Gera massa sintética inicial quando ainda há poucos logs reais coletados no ambiente SEC."""
    import random

    rng = random.Random(seed)
    rows: list[list[float]] = []

    for _ in range(num_normal):
        rows.append(
            [
                round(rng.uniform(2.1, 3.6), 4),   # url_entropy normal
                float(rng.randint(0, 2048)),        # payload_length normal
                round(rng.uniform(0.0, 0.08), 4),   # special_char_ratio baixo
                float(rng.randint(1, 30)),          # rpm normal
                0.0,                                # is_canary_triggered = 0
            ]
        )

    for _ in range(num_anomalous):
        rows.append(
            [
                round(rng.uniform(4.2, 5.8), 4),    # url_entropy alta (fuzzing/payload ofuscado)
                float(rng.randint(4096, 65536)),    # payload_length elevado
                round(rng.uniform(0.18, 0.55), 4),  # caracteres de injeção
                float(rng.randint(60, 300)),        # rajada de requisições
                float(rng.choice([0, 1])),          # canary opcionalmente acionada
            ]
        )

    return rows


def train_and_export_onnx(
    ocsf_log_path: Path,
    output_onnx_path: Path,
    contamination: float = 0.08,
    bootstrap_synthetic: bool = True,
) -> dict[str, object]:
    """Treina IsolationForest e exporta o modelo para ONNX com validação opcional via onnxruntime."""
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType

    rows = load_feature_matrix(ocsf_log_path)
    real_count = len(rows)

    if real_count < 30:
        if not bootstrap_synthetic:
            raise ValueError(
                f"Apenas {real_count} evento(s) OCSF encontrado(s) em '{ocsf_log_path}'. "
                "Colete pelo menos 30 eventos ou execute com --bootstrap-synthetic."
            )
        rows.extend(generate_synthetic_baseline())

    matrix = np.asarray(rows, dtype=np.float32)

    model = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(matrix)

    initial_type = [("float_input", FloatTensorType([None, len(FEATURE_COLUMNS)]))]
    onnx_model = convert_sklearn(
        model,
        initial_types=initial_type,
        target_opset={"": 15, "ai.onnx.ml": 3},
    )

    output_onnx_path.parent.mkdir(parents=True, exist_ok=True)
    output_onnx_path.write_bytes(onnx_model.SerializeToString())

    # Calcula métricas quantitativas de separação (prova auditável de evolução da ML)
    scores = model.decision_function(matrix)
    preds = model.predict(matrix)
    normal_mask = preds == 1
    anomaly_mask = preds == -1
    normal_score_mean = float(np.mean(scores[normal_mask])) if np.any(normal_mask) else 0.0
    anomaly_score_mean = float(np.mean(scores[anomaly_mask])) if np.any(anomaly_mask) else 0.0
    canary_samples = int(np.sum(matrix[:, 4] >= 1.0))

    # Validação de inferência ONNX caso onnxruntime esteja instalado
    onnx_verified = False
    try:
        import onnxruntime as ort

        session = ort.InferenceSession(str(output_onnx_path), providers=["CPUExecutionProvider"])
        input_name = session.get_inputs()[0].name
        sample = matrix[:3]
        _ = session.run(None, {input_name: sample})
        onnx_verified = True
    except ImportError:
        onnx_verified = False

    summary = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "real_ocsf_samples": real_count,
        "canary_samples": canary_samples,
        "total_training_samples": int(matrix.shape[0]),
        "detected_anomaly_rate": round(float(np.mean(anomaly_mask)), 4),
        "normal_score_mean": round(normal_score_mean, 4),
        "anomaly_score_mean": round(anomaly_score_mean, 4),
        "separation_gap": round(normal_score_mean - anomaly_score_mean, 4),
        "onnx_model_bytes": output_onnx_path.stat().st_size,
        "feature_columns": FEATURE_COLUMNS,
        "output_onnx": str(output_onnx_path),
        "onnx_runtime_verified": onnx_verified,
    }

    # Registra histórico acumulativo de evolução dos treinos em models/training_history.jsonl
    history_path = output_onnx_path.parent / "training_history.jsonl"
    with history_path.open("a", encoding="utf-8") as hist:
        hist.write(json.dumps(summary, ensure_ascii=False) + "\n")

    return summary


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Treina IsolationForest sobre logs OCSF e exporta modelo ONNX.")
    parser.add_argument("--input", type=Path, default=repo_root / "logs" / "kestrelward-ocsf.jsonl")
    parser.add_argument("--output", type=Path, default=repo_root / "ml-pipeline" / "models" / "kestrelward_anomaly.onnx")
    parser.add_argument("--contamination", type=float, default=0.08)
    parser.add_argument("--no-bootstrap-synthetic", action="store_true")
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    summary = train_and_export_onnx(
        ocsf_log_path=args.input,
        output_onnx_path=args.output,
        contamination=args.contamination,
        bootstrap_synthetic=not args.no_bootstrap_synthetic,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
