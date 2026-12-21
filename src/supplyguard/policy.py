from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

HOME = Path(os.environ.get("SUPPLYGUARD_HOME", Path(__file__).resolve().parents[2]))


@dataclass
class Policy:
    allowed_repositories: list[str]
    require_digest: bool = True
    trusted_keys: list[str] = field(default_factory=list)
    allowed_builders: list[str] = field(default_factory=list)
    allowed_source_repos: list[str] = field(default_factory=list)
    allowed_refs: list[str] = field(default_factory=list)
    sbom_crosscheck: bool = True
    block_severity: list[str] = field(default_factory=lambda: ["CRITICAL", "HIGH"])
    advisories: list[dict] = field(default_factory=list)
    deny_licenses: list[str] = field(default_factory=list)
    banned: list[str] = field(default_factory=list)
    popular: list[str] = field(default_factory=list)
    max_distance: int = 2


def load_policy(path: Path | str | None = None) -> Policy:
    p = Path(path or os.environ.get("SUPPLYGUARD_POLICY", HOME / "policy" / "policy.yml"))
    d = yaml.safe_load(p.read_text(encoding="utf-8"))
    base = p.parent
    adv = json.loads((base / d["vulnerabilities"]["advisories"]).read_text(encoding="utf-8"))["advisories"]
    pop = [ln.strip().lower() for ln in (base / d["suspicious"]["popular"]).read_text(encoding="utf-8").splitlines()
           if ln.strip() and not ln.startswith("#")]
    prov = d.get("provenance") or {}
    keys = [k for k in d.get("trusted_keys", [])]
    if os.environ.get("SUPPLYGUARD_TRUSTED_KEYS"):
        keys = os.environ["SUPPLYGUARD_TRUSTED_KEYS"].split(",")
    return Policy(allowed_repositories=d["allowed_repositories"], require_digest=d.get("require_digest", True),
                  trusted_keys=keys, allowed_builders=prov.get("allowed_builders", []),
                  allowed_source_repos=prov.get("allowed_repositories", []), allowed_refs=prov.get("allowed_refs", []),
                  sbom_crosscheck=d.get("sbom_crosscheck", True),
                  block_severity=[s.upper() for s in d["vulnerabilities"].get("block_severity", [])], advisories=adv,
                  deny_licenses=d.get("licenses", {}).get("deny", []),
                  banned=[b.lower() for b in d["suspicious"].get("banned", [])], popular=pop,
                  max_distance=d["suspicious"].get("max_distance", 2))
