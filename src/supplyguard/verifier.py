"""Cómo el gate habla con el registro: firmas y atestaciones con Cosign, inventario con Syft.

La política nunca confía en lo que dice la imagen: confía en lo que está firmado con una llave de confianza. Si Cosign
no puede verificar, la respuesta es "no hay" (falla cerrada).
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
from typing import Protocol

PREDICATES = {"sbom": "cyclonedx", "provenance": "slsaprovenance1"}


class Verifier(Protocol):
    def signed(self, ref: str, keys: list[str]) -> tuple[bool, str]: ...
    def attestation(self, ref: str, kind: str, keys: list[str]) -> tuple[dict | None, str]: ...
    def scan(self, ref: str) -> dict: ...


def _flags() -> list[str]:
    # Laboratorio: el registro es HTTP y no se usa el registro público de transparencia (Rekor), para no publicar nada.
    out = ["--insecure-ignore-tlog=true"]
    if os.environ.get("SUPPLYGUARD_INSECURE_REGISTRY", "") == "1":
        out += ["--allow-http-registry", "--allow-insecure-registry"]
    return out


def _run(cmd: list[str], timeout: int = 180) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603 - lista fija
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", f"tiempo agotado ({timeout} s)")


EXPLAIN = [("no signatures found", "la imagen no tiene firma"),
           ("invalid signature", "la firma no es de una llave de confianza"),
           ("accepted signatures do not match threshold", "lo firmó una llave que no es de confianza"),
           ("no matching attestations", "no hay una atestación de ese tipo"),
           ("tiempo agotado", "Cosign no respondió a tiempo")]


def _err(p: subprocess.CompletedProcess) -> str:
    lines = [ln for ln in (p.stderr or "").splitlines() if ln.strip()]
    raw = re.sub(r"^.*?error during command execution:\s*", "", lines[-1] if lines else f"código {p.returncode}").strip()
    for key, text in EXPLAIN:
        if key in raw:
            return f"{text} (cosign: {raw[:160]})"
    return f"cosign: {raw[:250]}"


class CosignVerifier:
    def signed(self, ref: str, keys: list[str]) -> tuple[bool, str]:
        last = "sin llaves de confianza"
        for k in keys:
            p = _run(["cosign", "verify", "--key", k, *_flags(), ref])
            if p.returncode == 0:
                return True, f"firma válida con {os.path.basename(k)}"
            last = _err(p)
        return False, last

    def attestation(self, ref: str, kind: str, keys: list[str]) -> tuple[dict | None, str]:
        last = "sin llaves de confianza"
        for k in keys:
            p = _run(["cosign", "verify-attestation", "--key", k, "--type", PREDICATES[kind], *_flags(), ref])
            if p.returncode == 0:
                for line in reversed([ln for ln in p.stdout.splitlines() if ln.strip()]):
                    env = json.loads(line)
                    return json.loads(base64.b64decode(env["payload"])), f"atestación firmada con {os.path.basename(k)}"
            last = _err(p)
        return None, last

    def scan(self, ref: str) -> dict:
        env = dict(os.environ)
        if os.environ.get("SUPPLYGUARD_INSECURE_REGISTRY", "") == "1":
            env["SYFT_REGISTRY_INSECURE_USE_HTTP"] = "true"
        p = subprocess.run(["syft", "scan", f"registry:{ref}", "-o", "cyclonedx-json", "-q"],  # noqa: S603,S607
                           capture_output=True, text=True, timeout=300, check=False, env=env)
        if p.returncode != 0:
            raise RuntimeError(_err(p))
        return json.loads(p.stdout)
