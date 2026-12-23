"""Loop de retreino de ML — MLOps do KestrelWard (Etapa 14), agnóstico de nuvem.

É um CLI que qualquer agendador roda (Cloud Run Job + Scheduler no GCP, Fargate + EventBridge na AWS, Container Apps
Job no Azure, cron on-prem). A cada ciclo:

    janela deslizante do OCSF  ->  treina CANDIDATO  ->  mede deriva vs. produção  ->  registra  ->  recomenda

**Nunca promove.** O candidato vai para `models/versions/vN/model.onnx` e entra no registro como `candidate`. A
produção vigente (o único .onnx que o .NET carrega) só muda por um ato humano aprovado (`promote_model.py`).

Honestidade embutida:
- Em modo de produção, se a janela tiver menos que o mínimo de amostras REAIS, o job **segura** (HOLD) em vez de
  completar com dados sintéticos — não se treina um modelo de produção com massa inventada.
- Deriva (PSI) é sinal para revisão humana, não gatilho de deploy.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

from train_anomaly_detector import FEATURE_COLUMNS
import drift as drift_mod
from model_registry import ModelRegistry, ModelVersion, matrix_fingerprint
from drift import FeatureBaseline, build_baseline, compute_drift

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
except Exception:  # noqa: BLE001
    pass

MIN_REAL_SAMPLES = 50  # abaixo disso, em produção, o job SEGURA (não treina com sintético).


def _event_time_ms(evt: dict) -> int | None:
    t = evt.get("time")
    if isinstance(t, (int, float)):
        return int(t)
    iso = evt.get("time_iso")
    if isinstance(iso, str):
        try:
            return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp() * 1000)
        except ValueError:
            return None
    return None


def load_windowed_matrix(ocsf_path: Path, window_days: int, now_ms: int | None = None):
    """Lê a matriz de features só dos eventos dentro da janela deslizante [now - window_days, now]."""
    if now_ms is None:
        now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    cutoff = now_ms - window_days * 86_400_000
    rows: list[list[float]] = []
    total = 0
    in_window = 0
    if ocsf_path.is_file():
        with ocsf_path.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    evt = json.loads(line)
                except json.JSONDecodeError:
                    continue
                total += 1
                ml = evt.get("ml_features")
                if not isinstance(ml, dict):
                    continue
                tms = _event_time_ms(evt)
                if tms is not None and tms < cutoff:
                    continue
                in_window += 1
                rows.append([float(ml.get(c, 0.0)) for c in FEATURE_COLUMNS])
    window = {"window_days": window_days, "cutoff_ms": cutoff, "now_ms": now_ms,
              "events_total": total, "events_in_window": in_window}
    return rows, window


def train_matrix(matrix, contamination: float = 0.08):
    """Treina IsolationForest sobre a matriz e devolve (onnx_bytes, metrics)."""
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType

    mat = np.asarray(matrix, dtype=np.float32)
    model = IsolationForest(n_estimators=150, contamination=contamination, random_state=42, n_jobs=-1)
    model.fit(mat)

    onnx_model = convert_sklearn(
        model, initial_types=[("float_input", FloatTensorType([None, len(FEATURE_COLUMNS)]))],
        target_opset={"": 15, "ai.onnx.ml": 3})

    scores = model.decision_function(mat)
    preds = model.predict(mat)
    normal = scores[preds == 1]
    anomaly = scores[preds == -1]
    nmean = float(np.mean(normal)) if normal.size else 0.0
    amean = float(np.mean(anomaly)) if anomaly.size else 0.0
    metrics = {
        "total_training_samples": int(mat.shape[0]),
        "detected_anomaly_rate": round(float(np.mean(preds == -1)), 4),
        "normal_score_mean": round(nmean, 4),
        "anomaly_score_mean": round(amean, 4),
        "separation_gap": round(nmean - amean, 4),
    }
    return onnx_model.SerializeToString(), metrics


def _baselines_for(matrix) -> list[FeatureBaseline]:
    import numpy as np
    mat = np.asarray(matrix, dtype=float)
    out = []
    for i, col in enumerate(FEATURE_COLUMNS):
        out.append(build_baseline([float(v) for v in mat[:, i]] if mat.size else [], col))
    return out


def _recommendation(prod: ModelVersion | None, metrics: dict, drift_report) -> dict:
    """Decide HONESTAMENTE entre recomendar promoção ou segurar — sem jamais promover."""
    if prod is None:
        return {"action": "promote-first-model",
                "reason": "Não há produção vigente; o primeiro modelo precisa de aprovação humana para virar produção."}
    gap_now = metrics["separation_gap"]
    gap_prod = prod.metrics.get("separation_gap", 0.0)
    improved = gap_now >= gap_prod
    drifted = drift_report.overall_level in ("moderate", "significant")
    if drifted and improved:
        return {"action": "recommend-promote",
                "reason": f"Deriva {drift_report.overall_level} e separação não piorou "
                          f"(gap {gap_now} vs produção {gap_prod}); candidato acompanha melhor o tráfego atual."}
    if drifted and not improved:
        return {"action": "hold-review",
                "reason": f"Deriva {drift_report.overall_level}, mas a separação do candidato piorou "
                          f"({gap_now} < {gap_prod}); revisar antes de promover."}
    return {"action": "hold",
            "reason": "Distribuição estável vs produção; sem necessidade de trocar o modelo."}


def retrain(ocsf_path: Path, registry_path: Path, versions_dir: Path, window_days: int,
            contamination: float, allow_synthetic: bool, now_ms: int | None = None) -> dict:
    matrix, window = load_windowed_matrix(ocsf_path, window_days, now_ms)
    real_count = len(matrix)

    if real_count < MIN_REAL_SAMPLES:
        if not allow_synthetic:
            return {"status": "hold", "reason": f"janela tem {real_count} amostra(s) reais (< {MIN_REAL_SAMPLES}); "
                    "segurando — não se treina produção com dados sintéticos.", "window": window}
        from train_anomaly_detector import generate_synthetic_baseline
        matrix = matrix + generate_synthetic_baseline()
        window["synthetic_added"] = True

    registry = ModelRegistry(registry_path)
    prod = registry.production()

    onnx_bytes, metrics = train_matrix(matrix, contamination)
    version = registry.next_version()
    vdir = versions_dir / f"v{version}"
    vdir.mkdir(parents=True, exist_ok=True)
    model_path = vdir / "model.onnx"
    model_path.write_bytes(onnx_bytes)

    baselines = _baselines_for(matrix)
    drift_report = (compute_drift([FeatureBaseline.from_json(b) for b in prod.baselines], matrix, FEATURE_COLUMNS)
                    if prod and prod.baselines else
                    drift_mod.DriftReport({c: {"psi": 0.0, "level": "baseline"} for c in FEATURE_COLUMNS},
                                          0.0, "baseline", "Primeiro modelo: sem produção anterior para comparar."))

    mv = ModelVersion(
        version=version, status="candidate", trained_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        model_path=str(model_path), window=window,
        sample_counts={"real": real_count, "trained_on": len(matrix)},
        data_fingerprint=matrix_fingerprint(matrix), metrics=metrics,
        drift=drift_report.to_json(), baselines=[b.to_json() for b in baselines],
        feature_columns=list(FEATURE_COLUMNS))
    registry.add_candidate(mv)

    rec = _recommendation(prod, metrics, drift_report)
    return {"status": "candidate-registered", "version": version, "model_path": str(model_path),
            "metrics": metrics, "drift": drift_report.to_json(), "recommendation": rec,
            "production_version": prod.version if prod else None, "window": window,
            "note": "Candidato registrado. NÃO promovido: a promoção exige aprovação humana (promote_model.py)."}


def _cmd_run(args: argparse.Namespace) -> int:
    summary = retrain(args.input, args.registry, args.versions_dir, args.window_days,
                      args.contamination, args.allow_synthetic)
    out = json.dumps(summary, indent=2, ensure_ascii=False)
    if args.json_out:
        Path(args.json_out).write_text(out, encoding="utf-8")
    print(out)
    return 0


def main(argv=None) -> int:
    repo = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description="Retreina o detector de anomalias (candidato); nunca promove.")
    ap.add_argument("--input", type=Path, default=repo / "logs" / "kestrelward-ocsf.jsonl")
    ap.add_argument("--registry", type=Path, default=repo / "ml-pipeline" / "models" / "registry.json")
    ap.add_argument("--versions-dir", type=Path, default=repo / "ml-pipeline" / "models" / "versions")
    ap.add_argument("--window-days", type=int, default=14)
    ap.add_argument("--contamination", type=float, default=0.08)
    ap.add_argument("--allow-synthetic", action="store_true",
                    help="Permite completar com massa sintética quando há poucos dados reais (só para bootstrap/lab).")
    ap.add_argument("--json-out", type=Path, default=None)
    ap.set_defaults(func=_cmd_run)
    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
