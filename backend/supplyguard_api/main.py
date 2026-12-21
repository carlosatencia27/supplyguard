"""El gate de SupplyGuard y la API de su panel.

- POST /api/admission  {image}         lo llama quien despliega (token de despliegue). Devuelve la decisión.
- POST /validate                        webhook de admisión de Kubernetes (AdmissionReview v1). Solo red interna.
- Excepciones VEX, corridas del laboratorio, política y auditoría para el panel.

Secretos (variable o archivo NAME_FILE): SUPPLYGUARD_DEPLOYER_TOKEN, SUPPLYGUARD_INGEST_TOKEN, SUPPLYGUARD_ANALYSTS.
"""
from __future__ import annotations

import hmac
import re
from datetime import date, timedelta

from fastapi import Body, Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from supplyguard.gate import RULES, decide
from supplyguard.policy import Policy, load_policy
from supplyguard.verifier import CosignVerifier, Verifier

from .db import Audit, Decision, Run, VexException, aware, make_session_factory, now
from .secrets_io import bearer, pairs, secret

MAX_EXCEPTION_DAYS = 90
JUSTIFICATIONS = ["component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"]


class AdmissionIn(BaseModel):
    image: str = Field(min_length=3, max_length=300)
    environment: str = Field(default="produccion", pattern=r"^[a-z0-9-]{1,40}$")


class ExceptionIn(BaseModel):
    digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    advisory: str = Field(max_length=40)
    justification: str
    reason: str = Field(min_length=15, max_length=800)
    expires_on: date


class RunIn(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    report: dict


def create_app(database_url: str | None = None, policy: Policy | None = None, verifier: Verifier | None = None):
    Session = make_session_factory(database_url)
    pol = policy or load_policy()
    ver = verifier or CosignVerifier()
    advisories = {a["id"] for a in pol.advisories}
    app = FastAPI(title="SupplyGuard · gate", docs_url=None, redoc_url=None)

    def db():
        with Session() as s:
            yield s

    def _token(name: str, authorization: str | None) -> None:
        expected = secret(name)
        if not expected or not hmac.compare_digest(bearer(authorization).encode(), expected.encode()):
            raise HTTPException(401, "token inválido")

    def deployer(authorization: str | None = Header(None)) -> None:
        _token("SUPPLYGUARD_DEPLOYER_TOKEN", authorization)

    def ingest(authorization: str | None = Header(None)) -> None:
        _token("SUPPLYGUARD_INGEST_TOKEN", authorization)

    def analyst(authorization: str | None = Header(None)) -> str:
        tok = bearer(authorization)
        for t, name in pairs(secret("SUPPLYGUARD_ANALYSTS")).items():
            if tok and hmac.compare_digest(tok.encode(), t.encode()):
                return name
        raise HTTPException(401, "token de analista inválido")

    def active_exceptions(s) -> list[dict]:
        today = date.today()
        return [{"digest": e.digest, "advisory": e.advisory, "approved_by": e.approved_by,
                 "expires_on": e.expires_on.isoformat()} for e in s.scalars(select(VexException))
                if e.revoked_at is None and e.expires_on >= today]

    def admit(ref: str, env: str, who: str, s) -> dict:
        d = decide(ref.strip(), pol, ver, active_exceptions(s))
        row = Decision(ts=now(), ref=ref[:300], environment=env, requested_by=who, allowed=d["allowed"],
                       failed=d["failed"], rules=d["rules"], summary={**d["summary"], "not_evaluated": d["not_evaluated"]},
                       latency_ms=d["latency_ms"])
        s.add(row)
        s.commit()
        return {**d, "id": row.id}

    def _dec(r: Decision, full: bool = False) -> dict:
        out = {"id": r.id, "ts": aware(r.ts).isoformat(), "ref": r.ref, "environment": r.environment,
               "requested_by": r.requested_by, "allowed": r.allowed, "failed": r.failed, "latency_ms": r.latency_ms}
        if full:
            out.update(rules=r.rules, summary=r.summary)
        return out

    def _exc(e: VexException) -> dict:
        return {"id": e.id, "digest": e.digest, "advisory": e.advisory, "justification": e.justification,
                "reason": e.reason, "approved_by": e.approved_by, "created_at": aware(e.created_at).isoformat(),
                "expires_on": e.expires_on.isoformat(), "revoked_by": e.revoked_by,
                "active": e.revoked_at is None and e.expires_on >= date.today()}

    @app.get("/api/health")
    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/api/admission")
    def admission(body: AdmissionIn, _: None = Depends(deployer), s=Depends(db)):
        return admit(body.image, body.environment, "despliegue", s)

    @app.post("/validate")
    def validate(review: dict = Body(...), s=Depends(db)):
        """Webhook de admisión de Kubernetes: niega el Pod si alguno de sus contenedores no pasa el gate."""
        req = review.get("request") or {}
        spec = ((req.get("object") or {}).get("spec") or {})
        images = [c.get("image", "") for k in ("initContainers", "containers", "ephemeralContainers")
                  for c in spec.get(k) or []]
        denied = []
        for img in images[:20]:
            d = admit(img, req.get("namespace") or "kubernetes", "kubernetes", s)
            if not d["allowed"]:
                denied.append(f"{img}: {', '.join(d['failed'] + d['not_evaluated'])}")
        allowed = bool(images) and not denied
        resp = {"uid": req.get("uid", ""), "allowed": allowed}
        if not allowed:
            resp["status"] = {"code": 403, "message": "SupplyGuard: " + ("; ".join(denied) or "el Pod no tiene imágenes")}
        return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": resp}

    @app.get("/api/summary")
    def summary(s=Depends(db)):
        total = s.scalar(select(func.count()).select_from(Decision)) or 0
        allowed = s.scalar(select(func.count()).select_from(Decision).where(Decision.allowed.is_(True))) or 0
        by_rule = {r: 0 for r in RULES}
        for failed in s.scalars(select(Decision.failed)):
            for f in failed:
                by_rule[f] = by_rule.get(f, 0) + 1
        last = s.scalars(select(Run).order_by(Run.id.desc()).limit(1)).first()
        return {"decisions": total, "allowed": allowed, "denied": total - allowed, "by_rule": by_rule,
                "active_exceptions": len(active_exceptions(s)),
                "latest_run": {"id": last.id, "label": last.label, "created_at": aware(last.created_at).isoformat(),
                               "report": last.report} if last else None}

    @app.get("/api/decisions")
    def decisions(limit: int = 100, s=Depends(db)):
        return [_dec(r) for r in s.scalars(select(Decision).order_by(Decision.id.desc()).limit(min(max(limit, 1), 500)))]

    @app.get("/api/decisions/{did}")
    def decision(did: int, s=Depends(db)):
        r = s.get(Decision, did)
        if not r:
            raise HTTPException(404, "no existe")
        return _dec(r, full=True)

    @app.get("/api/exceptions")
    def exceptions(s=Depends(db)):
        return [_exc(e) for e in s.scalars(select(VexException).order_by(VexException.id.desc()))]

    @app.post("/api/exceptions", status_code=201)
    def add_exception(body: ExceptionIn, who: str = Depends(analyst), s=Depends(db)):
        if body.advisory not in advisories:
            raise HTTPException(422, f"aviso desconocido: {body.advisory}")
        if body.justification not in JUSTIFICATIONS:
            raise HTTPException(422, f"justificación VEX no válida; usa una de: {', '.join(JUSTIFICATIONS)}")
        today = date.today()
        if not today < body.expires_on <= today + timedelta(days=MAX_EXCEPTION_DAYS):
            raise HTTPException(422, f"el vencimiento debe estar entre mañana y {MAX_EXCEPTION_DAYS} días")
        if any(e["digest"] == body.digest and e["advisory"] == body.advisory for e in active_exceptions(s)):
            raise HTTPException(409, "ya hay una excepción vigente para esa imagen y ese aviso")
        e = VexException(digest=body.digest, advisory=body.advisory, justification=body.justification,
                         reason=body.reason, approved_by=who, created_at=now(), expires_on=body.expires_on)
        s.add(e)
        s.add(Audit(ts=now(), actor=who, action="crear_excepcion",
                    detail={"digest": body.digest, "advisory": body.advisory, "justification": body.justification,
                            "expires_on": body.expires_on.isoformat(), "reason": body.reason}))
        s.commit()
        return _exc(e)

    @app.post("/api/exceptions/{eid}/revoke")
    def revoke(eid: int, who: str = Depends(analyst), s=Depends(db)):
        e = s.get(VexException, eid)
        if not e:
            raise HTTPException(404, "no existe")
        if e.revoked_at:
            raise HTTPException(409, f"ya fue revocada por {e.revoked_by}")
        e.revoked_at, e.revoked_by = now(), who
        s.add(Audit(ts=now(), actor=who, action="revocar_excepcion", detail={"exception": eid}))
        s.commit()
        return _exc(e)

    @app.post("/api/runs", status_code=201)
    def add_run(body: RunIn, _: None = Depends(ingest), s=Depends(db)):
        r = Run(created_at=now(), label=body.label, report=body.report)
        s.add(r)
        s.commit()
        return {"id": r.id}

    @app.get("/api/policy")
    def policy_view():
        return {"allowed_repositories": pol.allowed_repositories, "require_digest": pol.require_digest,
                "allowed_builders": pol.allowed_builders, "allowed_source_repos": pol.allowed_source_repos,
                "allowed_refs": pol.allowed_refs, "sbom_crosscheck": pol.sbom_crosscheck,
                "block_severity": pol.block_severity, "deny_licenses": pol.deny_licenses, "banned": pol.banned,
                "advisories": pol.advisories, "rules": RULES,
                "trusted_keys": [re.sub(r".*/", "", k) for k in pol.trusted_keys]}

    @app.get("/api/audit")
    def audit(s=Depends(db)):
        return [{"id": a.id, "ts": aware(a.ts).isoformat(), "actor": a.actor, "action": a.action, "detail": a.detail}
                for a in s.scalars(select(Audit).order_by(Audit.id.desc()).limit(200))]

    return app
