import dataclasses

from supplyguard.metrics import compute, passed
from supplyguard.policy import load_policy


def test_lab_metrics_are_perfect():
    m = compute()
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (11, 0, 0, 2)
    assert m["exact_reasons"] == 13 and passed(m)


def test_permissive_policy_is_caught_by_metrics():
    """Negativo: si la política deja de revisar cosas, las métricas lo delatan."""
    pol = load_policy()
    lax = dataclasses.replace(pol, sbom_crosscheck=False, deny_licenses=[], popular=[], banned=[])
    m = compute(lax)
    assert m["fn"] == 3 and not passed(m)


def test_untrusted_builder_policy_blocks_everything():
    pol = dataclasses.replace(load_policy(), allowed_builders=[])
    m = compute(pol)
    assert m["fp"] == 2 and not passed(m)
