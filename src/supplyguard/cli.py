"""supplyguard: verifica imágenes antes de desplegar (SBOM, firma, procedencia) y corre el laboratorio."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date, timedelta
from pathlib import Path

from .gate import decide
from .lab import VARIANTS
from .metrics import compute, passed, score
from .policy import load_policy

ICON = {"ok": "✔", "falla": "✘", "no_evaluado": "?"}


def _print_decision(d: dict) -> None:
    print(f"\n{d['ref']}\n  → {'SE PUEDE DESPLEGAR' if d['allowed'] else 'BLOQUEADA'}  ({d['latency_ms']} ms)")
    for r in d["rules"]:
        print(f"  {ICON[r['status']]} {r['rule']:22} {r['detail']}")
        for it in r["items"][:5]:
            print(f"      · {it}")


def cmd_check(a) -> int:
    from .verifier import CosignVerifier
    d = decide(a.image, load_policy(a.policy), CosignVerifier())
    print(json.dumps(d, ensure_ascii=False, indent=2)) if a.json else _print_decision(d)
    return 0 if d["allowed"] else 1


def _print_metrics(m: dict) -> None:
    print(f"Imágenes: {m['images']}  TP {m['tp']}  FP {m['fp']}  FN {m['fn']}  TN {m['tn']}  "
          f"precisión {m['precision']}  recall {m['recall']}  motivos exactos {m['exact_reasons']}/{m['images']}")
    for r in m["rows"]:
        mark = "✔" if r["exact"] and r["allowed"] == r["expected_allowed"] else "✘"
        print(f"  {mark} {r['variant']:26} {'pasa' if r['allowed'] else 'bloqueada':10} {', '.join(r['failed']) or '—'}")


def cmd_metrics(a) -> int:
    m = compute(load_policy(a.policy))
    if a.json:
        print(json.dumps(m, ensure_ascii=False, indent=2))
    else:
        _print_metrics(m)
    return 0 if passed(m) else 1


def cmd_keys(a) -> int:
    from .pipeline import init_keys
    from .labsecrets import read_secret
    init_keys(Path(a.signing), read_secret("SUPPLYGUARD_COSIGN_PASSWORD"), Path(a.trust))
    print(f"llave privada en {a.signing} (solo el pipeline); pública en {a.trust} (la lee el gate)")
    return 0


def cmd_lab(a) -> int:
    """Pipeline real (crane + Syft + Cosign) → gate por HTTP → webhook de Kubernetes → métricas al panel."""
    import httpx

    from .pipeline import run
    from .labsecrets import analyst_token, read_secret

    api = os.environ.get("LAB_API", "http://gate:8000")
    print("1) Pipeline de CI: construir, generar SBOM, firmar y atestar las 13 imágenes")
    built = run(Path(a.signing), read_secret("SUPPLYGUARD_COSIGN_PASSWORD"), Path(a.out), a.base)
    deploy = {"Authorization": f"Bearer {read_secret('SUPPLYGUARD_DEPLOYER_TOKEN')}"}
    by_name = {v.name: v for v in VARIANTS}
    results, notes, ok = [], [], True
    with httpx.Client(base_url=api, timeout=600) as c:
        print("\n2) Gate: cada imagen pide permiso para desplegarse")
        for b in built:
            v = by_name[b["name"]]
            if b["exception"]:
                before = c.post("/api/admission", json={"image": b["request_ref"]}, headers=deploy).json()
                notes.append(f"{v.name} sin excepción: {'pasa' if before['allowed'] else 'bloqueada'} "
                             f"({', '.join(before['failed'])})")
                ok &= (not before["allowed"]) and before["failed"] == ["vulnerabilidades"]
                r = c.post("/api/exceptions", headers={"Authorization": f"Bearer {analyst_token('camila')}"}, json={
                    "digest": b["digest"], "advisory": b["exception"], "justification": "vulnerable_code_not_in_execute_path",
                    "reason": "La tienda nunca abre PDF subidos por usuarios; el módulo vulnerable no se usa.",
                    "expires_on": (date.today() + timedelta(days=30)).isoformat()})
                if r.status_code not in (201, 409):
                    raise RuntimeError(f"no se pudo crear la excepción: {r.status_code} {r.text}")
            d = c.post("/api/admission", json={"image": b["request_ref"]}, headers=deploy).json()
            results.append((v, d))
            pending = f" (+{len(d['not_evaluated'])} sin evaluar)" if d["not_evaluated"] else ""
            print(f"  {'✔' if d['allowed'] else '✘'} {v.name:26} {', '.join(d['failed']) or 'todo OK'}{pending}"
                  f"  ({d['latency_ms']} ms)")

        print("\n3) Kubernetes: webhook de admisión con un Pod bueno y uno con imagen sin firma")
        good = next(b for b in built if b["name"] == "buena")["digest_ref"]
        bad = next(b for b in built if b["name"] == "sin-firma")["digest_ref"]
        for label, images, expect in (("pod-bueno", [good], True), ("pod-con-imagen-sin-firma", [good, bad], False)):
            review = {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": {
                "uid": label, "namespace": "tienda", "object": {"spec": {"containers": [
                    {"name": f"c{i}", "image": img} for i, img in enumerate(images)]}}}}
            resp = c.post("/validate", json=review).json()["response"]
            notes.append(f"{label}: {'admitido' if resp['allowed'] else 'rechazado'}")
            ok &= resp["allowed"] is expect and resp["uid"] == label
            print(f"  {'✔' if resp['allowed'] is expect else '✘'} {label}: "
                  f"{'admitido' if resp['allowed'] else resp['status']['message'][:110]}")

        m = score(results)
        m["notes"] = notes
        m["images_built"] = [{k: b[k] for k in ("name", "description", "digest")} for b in built]
        ingest = {"Authorization": f"Bearer {read_secret('SUPPLYGUARD_INGEST_TOKEN')}"}
        c.post("/api/runs", json={"label": "laboratorio (pipeline real con Cosign y Syft)", "report": m},
               headers=ingest).raise_for_status()
    print("\n4) Resultado")
    _print_metrics(m)
    good_run = passed(m) and ok
    print("\nTodo dio lo esperado." if good_run else "\nALGO NO DIO LO ESPERADO.")
    return 0 if good_run else 1


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(prog="supplyguard", description=__doc__)
    p.add_argument("--policy", help="ruta de policy.yml")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("check", help="decide si una imagen se puede desplegar (usa cosign y syft)")
    s.add_argument("image")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_check)
    s = sub.add_parser("metrics", help="TP/FP del gate con las 13 imágenes (simulado, sin Docker)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_metrics)
    s = sub.add_parser("keys", help="crea las llaves del pipeline (laboratorio)")
    s.add_argument("--signing", default="/run/signing")
    s.add_argument("--trust", default="/run/trust")
    s.set_defaults(fn=cmd_keys)
    s = sub.add_parser("lab", help="laboratorio completo con el pipeline real (dentro de Docker Compose)")
    s.add_argument("--signing", default="/run/signing")
    s.add_argument("--out", default="/tmp/supplyguard-lab.json")  # noqa: S108 - archivo efímero del contenedor
    s.add_argument("--base", default="python:3.12-slim")
    s.set_defaults(fn=cmd_lab)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
