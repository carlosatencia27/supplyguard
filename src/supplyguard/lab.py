"""Las 13 imágenes del laboratorio de Acme Andina (empresa ficticia), cada una con un problema de cadena de suministro.

La misma definición sirve para el pipeline real (crane + Syft + Cosign en Docker) y para un verificador simulado que
corre en las pruebas sin Docker. Los paquetes acme-* son inventados; requests y pyyaml solo aparecen como metadatos.
"""
from __future__ import annotations

import io
import tarfile
from dataclasses import dataclass, field

REGISTRY = "registry:5000"
BUILDER = "https://ci.acme-andina.test/pipelines/build@v1"
SOURCE = "https://git.acme-andina.test/acme/tienda"
BASE_PKGS = [("acme-tienda", "1.4.0", "LicenseRef-Acme-Propietaria"), ("requests", "2.32.3", "Apache-2.0"),
             ("pyyaml", "6.0.2", "MIT")]


@dataclass
class Variant:
    name: str
    description: str
    extra: list[tuple[str, str, str]] = field(default_factory=list)  # paquetes además de los de base
    repo: str = "acme/tienda"
    sign_key: str | None = "trusted"        # trusted | attacker | None
    attest_key: str | None = "trusted"
    sbom: str = "real"                      # real | none | omit:<paquete>
    provenance: dict | None = field(default_factory=lambda: {"repository": SOURCE, "ref": "refs/heads/main"})
    request: str = "digest"                 # digest | tag
    exception: str | None = None            # aviso con excepción (VEX) para ESTA imagen
    expect_allowed: bool = False
    expect_failed: set[str] = field(default_factory=set)

    @property
    def packages(self) -> list[tuple[str, str, str]]:
        return BASE_PKGS + self.extra

    @property
    def tag(self) -> str:
        return f"{REGISTRY}/{self.repo}:{self.name}"


VARIANTS = [
    Variant("buena", "Construida por el pipeline, firmada, con SBOM y procedencia", expect_allowed=True),
    Variant("sin-firma", "Alguien la subió a mano: sin firma ni atestaciones", sign_key=None, attest_key=None,
            expect_failed={"firma", "sbom", "procedencia"}),
    Variant("llave-ajena", "Firmada y atestada con la llave de un atacante", sign_key="attacker", attest_key="attacker",
            expect_failed={"firma", "sbom", "procedencia"}),
    Variant("por-etiqueta", "Imagen buena, pero se pide desplegar por etiqueta", request="tag",
            expect_failed={"referencia"}),
    Variant("repo-ajeno", "Firmada, pero viene de un repositorio que no es de Acme", repo="terceros/tienda",
            expect_failed={"referencia"}),
    Variant("sin-sbom", "Firmada y con procedencia, pero sin SBOM", sbom="none", expect_failed={"sbom"}),
    Variant("desde-fork", "El pipeline construyó el código de un fork", expect_failed={"procedencia"},
            provenance={"repository": "https://git.acme-andina.test/atacante/tienda", "ref": "refs/heads/main"}),
    Variant("rama-sin-revisar", "Construida desde una rama de pruebas que nadie revisó", expect_failed={"procedencia"},
            provenance={"repository": SOURCE, "ref": "refs/heads/experimento"}),
    Variant("sbom-falso", "El SBOM firmado esconde un paquete vulnerable", extra=[("acme-legacy-pdf", "0.9.1", "MIT")],
            sbom="omit:acme-legacy-pdf", expect_failed={"sbom_fiel"}),
    Variant("vulnerable", "Trae un paquete con una vulnerabilidad crítica que ya tiene arreglo",
            extra=[("acme-legacy-pdf", "0.9.1", "MIT")], expect_failed={"vulnerabilidades"}),
    Variant("licencia-agpl", "Trae un paquete con licencia AGPL", extra=[("acme-reportes", "2.1.0", "AGPL-3.0-only")],
            expect_failed={"licencias"}),
    Variant("typosquatting", "Trae 'reqeusts', un nombre parecido a requests", extra=[("reqeusts", "2.31.0", "Apache-2.0")],
            expect_failed={"paquetes_sospechosos"}),
    Variant("vulnerable-con-excepcion", "Vulnerable, pero seguridad documentó que no le afecta (VEX) hasta una fecha",
            extra=[("acme-legacy-pdf", "0.9.2", "MIT")], exception="ACME-2026-0001", expect_allowed=True),
]


def _add(t: tarfile.TarFile, name: str, data: str) -> None:
    b = data.encode()
    ti = tarfile.TarInfo(name)
    ti.size, ti.mode, ti.mtime = len(b), 0o644, 0
    t.addfile(ti, io.BytesIO(b))


def layer(v: Variant) -> bytes:
    """Capa con la app y los metadatos de sus paquetes de Python (lo que Syft inventaría)."""
    buf = io.BytesIO()
    sp = "usr/local/lib/python3.12/site-packages/"
    with tarfile.open(fileobj=buf, mode="w") as t:
        _add(t, "app/app.py", f"# Tienda de Acme Andina (laboratorio) · variante {v.name}\nprint('tienda')\n")
        for name, ver, lic in v.packages:
            mod = name.replace("-", "_")
            _add(t, f"{sp}{mod}/__init__.py", f"__version__ = '{ver}'\n")
            _add(t, f"{sp}{mod}-{ver}.dist-info/METADATA",
                 f"Metadata-Version: 2.1\nName: {name}\nVersion: {ver}\nLicense: {lic}\n")
            _add(t, f"{sp}{mod}-{ver}.dist-info/RECORD", f"{mod}/__init__.py,,\n{mod}-{ver}.dist-info/METADATA,,\n")
    return buf.getvalue()


def cyclonedx(packages: list[tuple[str, str, str]]) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "name": n, "version": v, "licenses": [{"license": {"id": lic}}], "purl": f"pkg:pypi/{n}@{v}"}
        for n, v, lic in packages]}


def provenance(v: Variant, digest_hex: str) -> dict:
    return {"buildDefinition": {"buildType": "https://ci.acme-andina.test/build/v1",
                                "externalParameters": {**(v.provenance or {}), "commit": "3f9c2e1"}},
            "runDetails": {"builder": {"id": BUILDER}, "metadata": {"invocationId": f"build-{v.name}-{digest_hex[:8]}"}}}


class FakeVerifier:
    """Verificador simulado con la misma lógica que el pipeline real: para pruebas sin Docker ni Cosign."""

    def __init__(self, variants: list[Variant] | None = None):
        self.by_ref: dict[str, Variant] = {}
        self.digests: dict[str, str] = {}
        for i, v in enumerate(variants or VARIANTS):
            hexd = f"{i + 1:02x}" * 32
            self.digests[v.name] = hexd
            self.by_ref[f"{REGISTRY}/{v.repo}@sha256:{hexd}"] = v

    def ref(self, v: Variant) -> str:
        return v.tag if v.request == "tag" else f"{REGISTRY}/{v.repo}@sha256:{self.digests[v.name]}"

    def signed(self, ref, keys):
        v = self.by_ref.get(ref)
        return (True, "firma válida con cosign.pub") if v and v.sign_key == "trusted" else \
               (False, "no matching signatures" if v and v.sign_key else "no signatures found")

    def attestation(self, ref, kind, keys):
        v = self.by_ref.get(ref)
        if not v or v.attest_key != "trusted":
            return None, "no matching attestations"
        hexd = ref.split("@sha256:")[1]
        subj = [{"name": ref.split("@")[0], "digest": {"sha256": hexd}}]
        if kind == "sbom":
            if v.sbom == "none":
                return None, "no matching attestations"
            pk = [p for p in v.packages if not (v.sbom.startswith("omit:") and p[0] == v.sbom[5:])]
            return {"subject": subj, "predicate": cyclonedx(pk + [("pip", "24.0", "MIT")])}, "atestación firmada"
        if v.provenance is None:
            return None, "no matching attestations"
        return {"subject": subj, "predicate": provenance(v, hexd)}, "atestación firmada"

    def scan(self, ref):
        v = self.by_ref[ref]
        return cyclonedx(v.packages + [("pip", "24.0", "MIT")])
