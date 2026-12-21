"""TP/FP del gate con las 13 imágenes del laboratorio.

Positivo = el gate bloquea la imagen. TP: bloquea una mala. FP: bloquea una buena. FN: deja pasar una mala.
Además, cada imagen mala debe fallar EXACTAMENTE por las reglas esperadas (no basta con bloquearla).
"""
from __future__ import annotations

from datetime import date

from .gate import decide
from .lab import VARIANTS, FakeVerifier, Variant
from .policy import Policy, load_policy


def score(results: list[tuple[Variant, dict]]) -> dict:
    tp = fp = fn = tn = 0
    rows = []
    for v, d in results:
        bad = not v.expect_allowed
        blocked = not d["allowed"]
        tp += bad and blocked
        fn += bad and not blocked
        fp += (not bad) and blocked
        tn += (not bad) and not blocked
        exact = set(d["failed"]) == v.expect_failed
        rows.append({"variant": v.name, "description": v.description, "expected_allowed": v.expect_allowed,
                     "allowed": d["allowed"], "expected_failed": sorted(v.expect_failed), "failed": d["failed"],
                     "exact": exact})
    return {"images": len(results), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": round(tp / (tp + fp), 3) if tp + fp else 0.0, "recall": round(tp / (tp + fn), 3) if tp + fn else 0.0,
            "exact_reasons": sum(r["exact"] for r in rows), "rows": rows}


def compute(policy: Policy | None = None, today: date | None = None) -> dict:
    pol = policy or load_policy()
    fake = FakeVerifier()
    exceptions = [{"digest": fake.digests[v.name], "advisory": v.exception, "approved_by": "camila",
                   "expires_on": "2099-01-01"} for v in VARIANTS if v.exception]
    return score([(v, decide(fake.ref(v), pol, fake, exceptions, today)) for v in VARIANTS])


def passed(m: dict) -> bool:
    return m["fp"] == 0 and m["fn"] == 0 and m["exact_reasons"] == m["images"]
