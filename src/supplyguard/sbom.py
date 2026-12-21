"""Lectura de SBOM CycloneDX (lo que generan Syft y Trivy) y utilidades de comparación."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Component:
    name: str
    version: str
    ecosystem: str          # pypi, deb, apk…
    licenses: tuple[str, ...]


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503


def components(sbom: dict) -> list[Component]:
    out = []
    for c in sbom.get("components") or []:
        purl = c.get("purl") or ""
        if not purl.startswith("pkg:"):
            continue
        eco = purl[4:].split("/", 1)[0]
        lic = []
        for item in c.get("licenses") or []:
            if "license" in item:
                lic.append(item["license"].get("id") or item["license"].get("name") or "")
            elif "expression" in item:
                lic.append(item["expression"])
        out.append(Component(_norm(c["name"]) if eco == "pypi" else c["name"], str(c.get("version") or ""), eco,
                             tuple(x for x in lic if x)))
    return out


def app_packages(sbom: dict) -> dict[str, Component]:
    """Paquetes de la aplicación (PyPI): son los que controla el equipo y los que revisa la política."""
    return {c.name: c for c in components(sbom) if c.ecosystem == "pypi"}


def version_tuple(v: str) -> tuple:
    parts = []
    for p in re.split(r"[.+-]", v):
        parts.append((0, int(p)) if p.isdigit() else (1, p))
    return tuple(parts)


def damerau(a: str, b: str) -> int:
    """Distancia de edición con transposiciones (reqeusts ↔ requests = 1)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]
