"""Entrypoints unificados para os comandos CLI das edicoes modulares do KestrelWard."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(module_name: str, file_path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(module_name, str(file_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Nao foi possivel carregar modulo '{module_name}' em '{file_path}'.")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_cli() -> int:
    mod = _load_module("kestrelward_cli_mod", REPO_ROOT / "tools" / "KestrelWard.Cli" / "cli.py")
    return int(mod.main())


def run_codeguard() -> int:
    mod = _load_module("kestrelward_codeguard_mod", REPO_ROOT / "tools" / "KestrelWard.CodeGuard" / "scanner.py")
    return int(mod.main())


def run_mcp() -> None:
    mod = _load_module("kestrelward_mcp_mod", REPO_ROOT / "tools" / "KestrelWard.McpServer" / "server.py")
    server = mod.build_mcp_server()
    server.run()


def run_ml_train() -> int:
    mod = _load_module("kestrelward_train_mod", REPO_ROOT / "ml-pipeline" / "train_anomaly_detector.py")
    return int(mod.main())


def run_dataset_extract() -> int:
    mod = _load_module("kestrelward_extract_mod", REPO_ROOT / "ml-pipeline" / "dataset_extractor.py")
    return int(mod.main())
