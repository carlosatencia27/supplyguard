"""El gate: decide si una imagen se puede desplegar. Revisa 8 reglas y explica cada una.

1. referencia            viene de un repositorio permitido y se pide por digest (@sha256), no por etiqueta
2. firma                 firmada con una llave de confianza (Cosign)
3. sbom                  tiene un SBOM firmado con una llave de confianza
4. procedencia           atestación de procedencia (SLSA) firmada: constructor, repositorio y rama permitidos
5. sbom_fiel             el SBOM firmado coincide con lo que de verdad hay en la imagen (Syft)
6. vulnerabilidades      sin vulnerabilidades graves con arreglo disponible y sin excepción vigente
7. licencias             ningún paquete de la aplicación con licencia prohibida
8. paquetes_sospechosos  ni paquetes maliciosos conocidos ni nombres parecidos a paquetes populares

Falla cerrada: si una regla no se puede evaluar (falta el SBOM, el registro no responde…) queda "no_evaluado" y la
imagen NO se despliega.
"""
from __future__ import annotations

import re
import time
from datetime import date

from .policy import Policy
from .sbom import Component, app_packages, damerau, version_tuple
from .verifier import Verifier

RULES = ["referencia", "firma", "sbom", "procedencia", "sbom_fiel", "vulnerabilidades", "licencias", "paquetes_sospechosos"]
# host[:puerto]/ruta[:etiqueta]@sha256:… con la gramática de nombres de OCI (sin "..", sin mayúsculas)
DIGEST = re.compile(r"^(?P<repo>[a-z0-9.-]+(?::\d+)?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+)(?::[\w][\w.-]{0,127})?"
                    r"@sha256:(?P<hex>[a-f0-9]{64})$")


def _rule(name: str, status: str, detail: str, items: list[str] | None = None) -> dict:
    return {"rule": name, "status": status, "detail": detail, "items": (items or [])[:50]}


def vulnerable(pkgs: dict[str, Component], advisories: list[dict]) -> list[tuple[Component, dict]]:
    out = []
    for adv in advisories:
        c = pkgs.get(adv["package"])
        if c and adv.get("ecosystem", "pypi") == "pypi" and \
                version_tuple(adv["introduced"]) <= version_tuple(c.version) < version_tuple(adv["fixed"]):
            out.append((c, adv))
    return out


def decide(ref: str, policy: Policy, verifier: Verifier, exceptions: list[dict] | None = None,
           today: date | None = None) -> dict:
    t0 = time.perf_counter()
    today = today or date.today()
    rules: list[dict] = []
    summary: dict = {"packages": [], "provenance": None, "sbom_components": 0}

    def finish() -> dict:
        names = {r["rule"] for r in rules}
        for name in RULES:
            if name not in names:
                rules.append(_rule(name, "no_evaluado", "no se pudo evaluar porque falló una regla anterior"))
        rules.sort(key=lambda r: RULES.index(r["rule"]))
        failed = [r["rule"] for r in rules if r["status"] != "ok"]
        return {"ref": ref, "allowed": not failed, "failed": [r["rule"] for r in rules if r["status"] == "falla"],
                "not_evaluated": [r["rule"] for r in rules if r["status"] == "no_evaluado"], "rules": rules,
                "summary": summary, "latency_ms": round((time.perf_counter() - t0) * 1000, 1)}

    # 1. referencia: antes de cualquier contacto con el registro (evita que el gate consulte sitios arbitrarios)
    m = DIGEST.match(ref)
    repo_ok = any(ref.startswith(p) for p in policy.allowed_repositories)
    if not repo_ok:
        rules.append(_rule("referencia", "falla", "el repositorio no está en la lista permitida"))
        return finish()
    if "@" in ref and not m:
        rules.append(_rule("referencia", "falla", "referencia mal formada"))
        return finish()
    if policy.require_digest and not m:
        rules.append(_rule("referencia", "falla", "se pidió por etiqueta; hay que desplegar por digest (@sha256:…)"))
        return finish()
    rules.append(_rule("referencia", "ok", "repositorio permitido y digest fijo"))

    # 2. firma (si Cosign no responde, la regla queda "no_evaluado": falla cerrada)
    try:
        ok, why = verifier.signed(ref, policy.trusted_keys)
        rules.append(_rule("firma", "ok" if ok else "falla", why))
    except Exception as e:  # noqa: BLE001
        rules.append(_rule("firma", "no_evaluado", f"no se pudo verificar la firma: {e}"[:300]))

    def attest(kind: str) -> tuple[dict | None, str]:
        try:
            return verifier.attestation(ref, kind, policy.trusted_keys)
        except Exception as e:  # noqa: BLE001
            return None, f"no se pudo verificar la atestación: {e}"[:300]

    # 3. sbom firmado
    sbom_stmt, why = attest("sbom")
    sbom = sbom_stmt.get("predicate") if sbom_stmt else None
    if sbom_stmt and m and not any(s.get("digest", {}).get("sha256") == m["hex"] for s in sbom_stmt.get("subject", [])):
        sbom = None
        why = "el SBOM firmado es de otra imagen (digest distinto)"
    rules.append(_rule("sbom", "ok" if sbom else "falla", why))

    # 4. procedencia
    prov_stmt, why = attest("provenance")
    if prov_stmt:
        pred = prov_stmt.get("predicate") or {}
        builder = (pred.get("runDetails") or {}).get("builder", {}).get("id", "")
        params = (pred.get("buildDefinition") or {}).get("externalParameters") or {}
        src, gref = params.get("repository", ""), params.get("ref", "")
        summary["provenance"] = {"builder": builder, "repository": src, "ref": gref,
                                 "commit": params.get("commit", "")}
        bad = []
        if builder not in policy.allowed_builders:
            bad.append(f"constructor no permitido: {builder}")
        if src not in policy.allowed_source_repos:
            bad.append(f"repositorio no permitido: {src}")
        if policy.allowed_refs and gref not in policy.allowed_refs:
            bad.append(f"rama no permitida: {gref}")
        rules.append(_rule("procedencia", "falla" if bad else "ok",
                           "; ".join(bad) if bad else f"construida por {builder} desde {src} ({gref})", bad))
    else:
        rules.append(_rule("procedencia", "falla", why))

    if not sbom:
        return finish()
    pkgs = app_packages(sbom)
    summary["sbom_components"] = len(sbom.get("components") or [])
    summary["packages"] = [{"name": c.name, "version": c.version, "licenses": list(c.licenses)} for c in pkgs.values()]

    # 5. el SBOM dice la verdad
    if policy.sbom_crosscheck:
        try:
            real = app_packages(verifier.scan(ref))
        except Exception as e:  # noqa: BLE001 - cualquier fallo del inventario es "no evaluado"
            rules.append(_rule("sbom_fiel", "no_evaluado", f"no se pudo inventariar la imagen: {e}"[:300]))
        else:
            declared = {(c.name, c.version) for c in pkgs.values()}
            actual = {(c.name, c.version) for c in real.values()}
            missing = sorted(f"{n} {v} (está en la imagen y no en el SBOM)" for n, v in actual - declared)
            extra = sorted(f"{n} {v} (está en el SBOM y no en la imagen)" for n, v in declared - actual)
            rules.append(_rule("sbom_fiel", "falla" if missing or extra else "ok",
                               "el SBOM firmado no coincide con la imagen" if missing or extra else
                               f"{len(actual)} paquetes de la aplicación coinciden con el SBOM", missing + extra))
    else:
        rules.append(_rule("sbom_fiel", "ok", "comparación desactivada en la política"))

    # 6. vulnerabilidades (sobre el SBOM firmado)
    # excepciones (VEX): valen para UNA imagen (digest) y un aviso, y vencen
    active = {(e["digest"], e["advisory"]): e for e in exceptions or []
              if date.fromisoformat(str(e["expires_on"])) >= today}
    blocking, excepted = [], []
    for c, adv in vulnerable(pkgs, policy.advisories):
        label = f"{adv['id']} {adv['severity']} en {c.name} {c.version} (arreglado en {adv['fixed']})"
        if adv["severity"] not in policy.block_severity:
            continue
        exc = active.get((m["hex"] if m else "", adv["id"]))
        if exc:
            excepted.append(f"{label}: excepción de {exc['approved_by']} hasta {exc['expires_on']}")
        else:
            blocking.append(label)
    rules.append(_rule("vulnerabilidades", "falla" if blocking else "ok",
                       f"{len(blocking)} vulnerabilidades que bloquean" if blocking else
                       "sin vulnerabilidades que bloqueen" + (f" ({len(excepted)} con excepción vigente)" if excepted else ""),
                       blocking + excepted))

    # 7. licencias
    deny = {x.lower() for x in policy.deny_licenses}
    bad_lic = [f"{c.name} {c.version}: {', '.join(c.licenses)}" for c in pkgs.values()
               if any(lic.lower() in deny for lic in c.licenses)]
    rules.append(_rule("licencias", "falla" if bad_lic else "ok",
                       "licencias prohibidas" if bad_lic else "ninguna licencia prohibida", bad_lic))

    # 8. paquetes sospechosos
    sus = []
    for c in pkgs.values():
        if c.name in policy.banned:
            sus.append(f"{c.name}: paquete malicioso conocido")
        elif c.name not in policy.popular and len(c.name) >= 5:
            near = [p for p in policy.popular if damerau(c.name, p) <= policy.max_distance]
            if near:
                sus.append(f"{c.name}: se parece a {near[0]} (posible typosquatting)")
    rules.append(_rule("paquetes_sospechosos", "falla" if sus else "ok",
                       "paquetes sospechosos" if sus else "ningún paquete sospechoso", sus))
    return finish()
