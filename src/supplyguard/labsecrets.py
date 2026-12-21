"""Secretos del laboratorio: variable NAME o archivo NAME_FILE (volumen de Docker). Nunca en el repositorio."""
from __future__ import annotations

import os
from pathlib import Path


def read_secret(name: str) -> str:
    if os.environ.get(name):
        return os.environ[name]
    p = os.environ.get(f"{name}_FILE")
    if p and Path(p).exists():
        return Path(p).read_text(encoding="utf-8").strip()
    raise RuntimeError(f"falta el secreto {name} (variable {name} o archivo {name}_FILE)")


def analyst_token(name: str) -> str:
    for pair in read_secret("SUPPLYGUARD_ANALYSTS").split(","):
        who, _, tok = pair.partition("=")
        if who.strip() == name:
            return tok.strip()
    raise RuntimeError(f"no hay token para la analista {name}")
