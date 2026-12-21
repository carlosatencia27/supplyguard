"""Pipeline de CI del laboratorio: construye las 13 imágenes, las sube al registro local, las firma y las atesta.

Usa herramientas reales: crane (construye la imagen sin Docker: capa propia sobre python:3.12-slim), Syft (SBOM
CycloneDX) y Cosign (firma y atestaciones in-toto). Nada se publica en el registro público de transparencia (Rekor):
--tlog-upload=false. La llave del "atacante" se genera aquí mismo y se descarta.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .lab import REGISTRY, VARIANTS, Variant, layer, provenance

INSECURE = ["--allow-http-registry", "--allow-insecure-registry"]


def sh(cmd: list[str], env: dict | None = None, timeout: int = 300) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False,  # noqa: S603 - lista fija
                       env={**os.environ, **(env or {})})
    if p.returncode != 0:
        raise RuntimeError(f"{cmd[0]} {cmd[1]} falló: {(p.stderr or p.stdout).strip()[-400:]}")
    return p.stdout.strip()


def keypair(directory: Path, password: str) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    if not (directory / "cosign.key").exists():
        subprocess.run(["cosign", "generate-key-pair"], cwd=directory, capture_output=True, check=True,  # noqa: S603,S607
                       env={**os.environ, "COSIGN_PASSWORD": password}, timeout=60)
    return directory / "cosign.key", directory / "cosign.pub"


def build(v: Variant, base: str, work: Path, keys: dict[str, tuple[Path, str]]) -> dict:
    lt = work / f"{v.name}.tar"
    lt.write_bytes(layer(v))
    ref = sh(["crane", "append", "--insecure", "-f", str(lt), "-b", base, "-t", v.tag])  # repo@sha256:…
    digest = ref.split("@sha256:")[1]
    if v.sign_key:
        k, pw = keys[v.sign_key]
        sh(["cosign", "sign", "--key", str(k), "--use-signing-config=false", "--tlog-upload=false", *INSECURE, "-y", ref], {"COSIGN_PASSWORD": pw})
    if v.attest_key:
        k, pw = keys[v.attest_key]
        if v.sbom != "none":
            sbom = json.loads(sh(["syft", "scan", f"registry:{ref}", "-o", "cyclonedx-json", "-q"],
                                 {"SYFT_REGISTRY_INSECURE_USE_HTTP": "true"}))
            if v.sbom.startswith("omit:"):  # el "pipeline comprometido" esconde un paquete
                sbom["components"] = [c for c in sbom.get("components", []) if c.get("name") != v.sbom[5:]]
            (work / f"{v.name}.sbom.json").write_text(json.dumps(sbom), encoding="utf-8")
            sh(["cosign", "attest", "--key", str(k), "--use-signing-config=false", "--tlog-upload=false", *INSECURE, "-y", "--type", "cyclonedx",
                "--predicate", str(work / f"{v.name}.sbom.json"), ref], {"COSIGN_PASSWORD": pw})
        if v.provenance is not None:
            (work / f"{v.name}.prov.json").write_text(json.dumps(provenance(v, digest)), encoding="utf-8")
            sh(["cosign", "attest", "--key", str(k), "--use-signing-config=false", "--tlog-upload=false", *INSECURE, "-y", "--type", "slsaprovenance1",
                "--predicate", str(work / f"{v.name}.prov.json"), ref], {"COSIGN_PASSWORD": pw})
    return {"name": v.name, "description": v.description, "digest_ref": ref, "digest": digest,
            "request_ref": v.tag if v.request == "tag" else ref, "exception": v.exception,
            "expect_allowed": v.expect_allowed, "expect_failed": sorted(v.expect_failed)}


def init_keys(keys_dir: Path, password: str, trust_dir: Path) -> None:
    """Llaves del pipeline: la privada queda en el volumen de firma (solo CI), la pública se publica para el gate."""
    _, pub = keypair(keys_dir, password)
    trust_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(pub, trust_dir / "cosign.pub")


def run(keys_dir: Path, password: str, out: Path, base_src: str) -> list[dict]:
    trusted = (keys_dir / "cosign.key", keys_dir / "cosign.pub")
    if not trusted[0].exists():
        raise RuntimeError(f"no existe {trusted[0]}; corre primero `supplyguard keys`")
    base = f"{REGISTRY}/base/python:3.12-slim"
    sh(["crane", "copy", "--insecure", "--platform", "linux/amd64", base_src, base], timeout=600)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        attacker = keypair(tmp / "atacante", "llave-desechable")
        keys = {"trusted": (trusted[0], password), "attacker": (attacker[0], "llave-desechable")}
        built = []
        for v in VARIANTS:
            built.append(build(v, base, tmp, keys))
            print(f"  {v.name:26} {built[-1]['digest'][:12]}…  firma={v.sign_key or '—'} sbom={v.sbom}", flush=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(built, ensure_ascii=False, indent=2), encoding="utf-8")
    return built
