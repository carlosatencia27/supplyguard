from datetime import date

import pytest

from supplyguard.gate import RULES, decide
from supplyguard.lab import VARIANTS, FakeVerifier, Variant
from supplyguard.policy import load_policy
from supplyguard.sbom import app_packages, damerau, version_tuple

POL = load_policy()
FAKE = FakeVerifier()
BY = {v.name: v for v in VARIANTS}


def run(name, exceptions=None, today=None, verifier=FAKE, policy=POL):
    return decide(FAKE.ref(BY[name]), policy, verifier, exceptions, today)


def test_good_image_passes_all_eight_rules():
    d = run("buena")
    assert d["allowed"] and [r["rule"] for r in d["rules"]] == RULES
    assert all(r["status"] == "ok" for r in d["rules"])
    assert d["summary"]["provenance"]["repository"].endswith("/acme/tienda")


@pytest.mark.parametrize("v", [v for v in VARIANTS if not v.expect_allowed], ids=lambda v: v.name)
def test_each_bad_image_is_blocked_for_the_right_reason(v):
    d = decide(FAKE.ref(v), POL, FAKE)
    assert not d["allowed"]
    assert set(d["failed"]) == v.expect_failed


def test_reference_is_checked_before_contacting_the_registry():
    class Boom(FakeVerifier):
        def signed(self, ref, keys):
            raise AssertionError("no debió contactar el registro")
    for ref in ["evil.example.com/acme/tienda@sha256:" + "a" * 64,
                "registry:5000/acme/../x@sha256:" + "a" * 64,
                "registry:5000/acmeevil/tienda@sha256:" + "a" * 64,
                "registry:5000/acme/tienda:latest",
                "registry:5000/acme/tienda@sha256:ABC"]:
        d = decide(ref, POL, Boom())
        assert not d["allowed"] and d["failed"] == ["referencia"], ref


def test_tag_plus_digest_is_accepted_as_digest():
    v = BY["buena"]
    ref = FAKE.ref(v).replace("/acme/tienda@", "/acme/tienda:buena@")
    class Alias(FakeVerifier):
        def __init__(self):
            super().__init__()
            self.by_ref[ref] = v
    assert decide(ref, POL, Alias())["allowed"]


def test_verifier_errors_fail_closed():
    class Down(FakeVerifier):
        def signed(self, ref, keys):
            raise TimeoutError("registro caído")
        def attestation(self, ref, kind, keys):
            raise TimeoutError("registro caído")
    d = run("buena", verifier=Down())
    assert not d["allowed"] and "firma" in d["not_evaluated"]


def test_scan_error_is_not_evaluated_and_blocks():
    class NoScan(FakeVerifier):
        def scan(self, ref):
            raise RuntimeError("syft no respondió")
    d = run("buena", verifier=NoScan())
    assert not d["allowed"] and d["not_evaluated"] == ["sbom_fiel"]


def test_sbom_for_another_digest_is_rejected():
    class Swapped(FakeVerifier):
        def attestation(self, ref, kind, keys):
            st, why = super().attestation(ref, kind, keys)
            if st and kind == "sbom":
                st["subject"] = [{"digest": {"sha256": "f" * 64}}]
            return st, why
    d = run("buena", verifier=Swapped())
    assert "sbom" in d["failed"] and "otra imagen" in d["rules"][2]["detail"]


def test_exception_is_per_digest_and_expires():
    hexd = FAKE.digests["vulnerable-con-excepcion"]
    exc = [{"digest": hexd, "advisory": "ACME-2026-0001", "approved_by": "camila", "expires_on": "2026-12-31"}]
    assert run("vulnerable-con-excepcion", exc, today=date(2026, 12, 20))["allowed"]
    assert run("vulnerable-con-excepcion", exc, today=date(2027, 1, 1))["failed"] == ["vulnerabilidades"]   # vencida
    other = [{**exc[0], "digest": FAKE.digests["vulnerable"]}]
    assert run("vulnerable-con-excepcion", other, today=date(2026, 12, 20))["failed"] == ["vulnerabilidades"]


def test_medium_severity_does_not_block():
    v = Variant("media", "aviso MEDIUM", extra=[("acme-reportes", "1.5.0", "MIT")], expect_allowed=True)
    f = FakeVerifier([v])
    assert decide(f.ref(v), POL, f)["allowed"]


def test_fixed_version_is_not_vulnerable():
    v = Variant("arreglada", "ya actualizada", extra=[("acme-legacy-pdf", "1.0.0", "MIT")], expect_allowed=True)
    f = FakeVerifier([v])
    assert decide(f.ref(v), POL, f)["allowed"]


def test_helpers():
    assert damerau("reqeusts", "requests") == 1 and damerau("jellyfish", "jeIlyfish") == 1
    assert version_tuple("0.9.10") > version_tuple("0.9.2")
    sbom = {"components": [{"name": "PyYAML", "version": "6.0", "purl": "pkg:pypi/pyyaml@6.0"},
                           {"name": "libc6", "version": "2.36", "purl": "pkg:deb/debian/libc6@2.36"},
                           {"name": "sin-purl", "version": "1"}]}
    assert list(app_packages(sbom)) == ["pyyaml"]


def test_banned_package_is_suspicious():
    v = Variant("ctx", "malicioso", extra=[("ctx", "0.2.6", "MIT")], expect_failed={"paquetes_sospechosos"})
    f = FakeVerifier([v])
    assert decide(f.ref(v), POL, f)["failed"] == ["paquetes_sospechosos"]


def test_cosign_errors_are_explained():
    import subprocess

    from supplyguard.verifier import _err
    p = subprocess.CompletedProcess([], 1, "", "Error: x\nmain.go:69: error during command execution: no signatures found\n")
    assert _err(p).startswith("la imagen no tiene firma (cosign: no signatures found")
    assert _err(subprocess.CompletedProcess([], 1, "", "")) == "cosign: código 1"
