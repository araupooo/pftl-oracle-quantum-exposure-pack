"""Oracle report-size models and the hardness-assumption registry.

Two kinds of output live here, kept strictly apart:

1. CLOSED-FORM formulas evaluated from the published anchors in
   parameters.py (label: COMPUTED-FROM-PUBLISHED). A report is a
   fixed 96-byte header plus one signature per signer in the
   quorum (per-signer schemes) or one signature total (threshold /
   aggregated schemes). Each returns the byte count and the basis
   string naming the formula and anchor.
2. The assumption registry, which maps each scheme to its hardness
   class and derives Shor vulnerability from the class
   (discrete-log -> vulnerable; hash / lattice -> not). The
   derivation is cross-checked against the literal flags in
   parameters.py by run.py; a mismatch fails the pipeline.

Scaling models (used for the growth-factor table only). The
schemes do NOT share one kind of number, and the table must not
pretend they do:
  Per-signer schemes: the signature payload grows linearly with
    the quorum (quorum signatures, one per signer). The payload
    growth factor from quorum q1 to q2 is q2/q1, derived from the
    pack's own report model. The total report also carries the
    fixed 96-byte header, so total-report growth is smaller than
    the payload growth and is computed per scheme in the table.
  Threshold / aggregated schemes: ONE signature however many
    signers, so the report size is constant in the quorum: growth
    factor 1x, derived from the pack's own model.
  No asymptotic (Big-O) ratio is ever presented as a finite growth
  factor, and no growth factor is applied to a fixed-size object.
"""

from __future__ import annotations

# NOTE: parameters is imported as a MODULE (not `from ... import`)
# so that a mutation of P.REPORT_HEADER_BYTES in the mutation
# tests is visible here. Importing the int by value would copy it
# and the header mutation would silently not be detected.
import parameters as _P

from parameters import (
    HEARTBEAT_SCENARIOS_S,
    MODEL_NETWORKS,
    SCHEMES,
    UPDATE_SCENARIOS,
)

# Assumption classes Shor's algorithm breaks. Shor solves factoring
# and discrete logarithms (including ECDLP) in polynomial time; it
# does not break collision-resistant hashing (Grover only) or
# Module-SIS / Module-LWE.
SHOR_BREAKS = {"discrete-log"}


def shor_vulnerable(assumption_class: str) -> bool:
    """Derive Shor vulnerability from the hardness class."""
    return assumption_class in SHOR_BREAKS


def assumption_registry() -> dict:
    """Scheme -> {assumption, class, shor_vulnerable, kind}."""
    out = {}
    for name, s in SCHEMES.items():
        out[name] = {
            "assumption": s["assumption"],
            "assumption_class": s["assumption_class"],
            "shor_vulnerable": shor_vulnerable(s["assumption_class"]),
            "kind": s["kind"],
        }
    return out


def quorum_for_n(n: int) -> int:
    """OCR attestation quorum for a DON of n = 3f+1 nodes: f+1."""
    if (n - 1) % 3 != 0:
        raise ValueError(f"n={n} is not of the form 3f+1")
    return (n - 1) // 3 + 1


# ---------------------------------------------------------------------------
# Report-size formulas. Each returns (bytes, basis).
# ---------------------------------------------------------------------------

def sig_size_table() -> dict:
    """Published signature sizes for every scheme in the registry."""
    return {
        name: {
            "pk_bytes": s["pk_bytes"],
            "sk_bytes": s["sk_bytes"],
            "sig_bytes": s["sig_bytes"],
            "kind": s["kind"],
            "shor_vulnerable": shor_vulnerable(s["assumption_class"]),
        }
        for name, s in SCHEMES.items()
    }


def report_size_bytes(scheme: str, quorum: int,
                      include_keys: bool = False) -> tuple[int, str]:
    """On-chain report bytes for one feed update at this quorum.

    Header (96 bytes, model assumption) + quorum x sig_bytes for
    per-signer schemes, or + 1 x sig_bytes for threshold /
    aggregated schemes. With include_keys=True the signer public
    keys are also counted (quorum x pk_bytes, or 1 x pk_bytes for
    threshold schemes); by default they are assumed registered in
    the on-chain configuration and are not counted.
    """
    s = SCHEMES[scheme]
    n_sigs = 1 if s["kind"] == "threshold" else quorum
    size = _P.REPORT_HEADER_BYTES + n_sigs * s["sig_bytes"]
    if include_keys:
        size += n_sigs * s["pk_bytes"]
    basis = (
        f"{_P.REPORT_HEADER_BYTES}B header + {n_sigs} x {s['sig_bytes']}B "
        f"{scheme} signature"
        + (" + keys" if include_keys else " (keys in on-chain config)")
    )
    return size, basis


def report_size_table(quorum: int) -> dict:
    """Report size for every scheme at one quorum.

    Returns {scheme: {"bytes": int, "bytes_with_keys": int,
    "basis": str, "kind": "per-signer" | "threshold"}}.
    """
    out = {}
    for name in SCHEMES:
        b, basis = report_size_bytes(name, quorum)
        bk, _ = report_size_bytes(name, quorum, include_keys=True)
        out[name] = {
            "bytes": b,
            "bytes_with_keys": bk,
            "basis": basis,
            "kind": SCHEMES[name]["kind"],
        }
    return out


# Basis of each scheme's growth factor in the scaling table, so a
# reader (and the checkers) can tell which numbers are derived from
# the pack's own report model and which are constant by
# construction.
SCALING_BASIS = {
    "per-signer": "model-derived: signature payload grows linearly "
                  "with the quorum (q2/q1); the fixed 96-byte header "
                  "dilutes the total-report growth, computed per scheme",
    "threshold": "model-derived: one signature however many signers, "
                 "so the report size is constant in the quorum (1x)",
}


def scaling_factor_report(scheme: str, q1: int, q2: int) -> float:
    """Total-report growth factor from quorum q1 to q2.

    Derived from the pack's own report-size model: the ratio of the
    two computed report sizes. For per-signer schemes this is
    (96 + q2*s) / (96 + q1*s); for threshold schemes it is 1.0.
    """
    b1, _ = report_size_bytes(scheme, q1)
    b2, _ = report_size_bytes(scheme, q2)
    return b2 / b1


def payload_growth_factor(q1: int, q2: int) -> float:
    """Signature-payload growth factor from quorum q1 to q2.

    Per-signer schemes only: q2/q1, from the pack's own model
    (the header is excluded here, so this is the pure payload
    ratio). Threshold schemes have no payload growth (1x).
    """
    return q2 / q1


def migration_costs(quorum: int) -> dict:
    """On-chain cost sketch at one quorum.

    Report bytes multiplied by a flat 16 gas/byte calldata rate
    (EIP-2028: 16 gas per non-zero calldata byte) — a transparent,
    WORST-CASE sketch, not a measured gas figure: it assumes every
    calldata byte is non-zero, so 16 gas/byte is the maximum per
    byte (zero bytes cost 4 gas). Signature verification itself
    (ecrecover, Ed25519 precompile, ML-DSA verification) is NOT
    covered by this sketch and is stated as unmodelled. Daily gas
    multiplies the per-report figure by the update-cadence
    scenarios in parameters.py (model scenarios, not measured feed
    cadences).
    """
    table = report_size_table(quorum)
    out = {}
    for name, entry in table.items():
        per_report = entry["bytes"] * 16
        out[name] = {
            "report_bytes": entry["bytes"],
            "report_bytes_with_keys": entry["bytes_with_keys"],
            "calldata_gas_at_16_per_byte": per_report,
            "daily_gas": {
                scenario: per_report * updates
                for scenario, updates in UPDATE_SCENARIOS.items()
            },
            "kind": entry["kind"],
        }
    return out


def staleness_exposure() -> dict:
    """Worst-case stale-price window per heartbeat scenario.

    A forged or stale price can sit on chain until the next update
    replaces it; the window is bounded by the heartbeat interval
    (model parameter). Returns {heartbeat_s: window_s}; the window
    equals the heartbeat by construction of the model.
    """
    return {str(h): h for h in HEARTBEAT_SCENARIOS_S}
