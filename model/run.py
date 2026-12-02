"""Benchmark runner: published oracle signature-size tables + local
toy-model demos.

Produces, in the output directory given on the command line:
  results.json    — DETERMINISTIC: signature-size tables computed
                    from published parameters, report sizes per
                    quorum, scaling factors, assumption registry,
                    toy-demo outcomes (toy Schnorr signing, feed
                    aggregation, timelock, toy discrete log).
                    Byte-compared across runs.
  sizes_table.txt — DETERMINISTIC human-readable size table.
  timings.json    — NON-DETERMINISTIC: local wall-clock medians for
                    the toy models only. Snapshot-hashed, never
                    byte-compared.
  provenance.json — NON-DETERMINISTIC: live environment of the run.

Then runs the fail-closed checks (check_parameter_tables +
cross_check). Exit 0 iff every check passes; the runner prints
"RESULT: all N checks PASSED" on success and fails closed otherwise.

Usage: python3 model/run.py <outdir>   (run from the pack directory)
"""

from __future__ import annotations

import json
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import oracle_demo as D  # noqa: E402
import oracle_models as M  # noqa: E402
import parameters as P  # noqa: E402

# Fail-closed anchor: the timing label recorded in results.json and
# in parameters.py must equal this literal exactly. The mutation
# tests flip the label in either place and must trip the checks.
REQUIRED_TIMING_LABEL = (
    "toy-model local timings (pure-Python toy Schnorr signatures, "
    "feed aggregation and small-group discrete-log demos); "
    "NOT production oracle performance"
)

CHECKS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, bool(ok), detail))
    print(f"  {'PASS' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))


# ---------------------------------------------------------------------------
# Fail-closed checks
# ---------------------------------------------------------------------------

def check_parameter_tables() -> bool:
    """Published anchors vs the closed-form formulas (no results yet)."""
    print("--- parameter-table checks ---")
    # ML-DSA sizes from FIPS 204 Table 2 (verified live 2 Dec 2026).
    for name, pk, sk, sig in (
            ("ML-DSA-44", 1312, 2560, 2420),
            ("ML-DSA-65", 1952, 4032, 3309),
            ("ML-DSA-87", 2592, 4896, 4627)):
        s = P.SCHEMES[name]
        check(f"tables/{name.lower()}-sizes",
              s["pk_bytes"] == pk and s["sk_bytes"] == sk
              and s["sig_bytes"] == sig,
              f"pk {s['pk_bytes']} sk {s['sk_bytes']} sig {s['sig_bytes']}")
    # SLH-DSA sizes from FIPS 205 Table 2 (verified live 2 Dec 2026).
    for name, pk, sig in (
            ("SLH-DSA-128s", 32, 7856),
            ("SLH-DSA-128f", 32, 17088),
            ("SLH-DSA-192s", 48, 16224),
            ("SLH-DSA-192f", 48, 35664),
            ("SLH-DSA-256s", 64, 29792),
            ("SLH-DSA-256f", 64, 49856)):
        s = P.SCHEMES[name]
        check(f"tables/{name.lower()}-sizes",
              s["pk_bytes"] == pk and s["sig_bytes"] == sig,
              f"pk {s['pk_bytes']} sig {s['sig_bytes']}")
    # SLH-DSA private keys are DERIVED from FIPS 205 section 3
    # (sk is 4n bytes): 64 / 96 / 128 for n = 16 / 24 / 32.
    for name, sk in (("SLH-DSA-128s", 64), ("SLH-DSA-128f", 64),
                     ("SLH-DSA-192s", 96), ("SLH-DSA-192f", 96),
                     ("SLH-DSA-256s", 128), ("SLH-DSA-256f", 128)):
        check(f"tables/{name.lower()}-sk-derived",
              P.SCHEMES[name]["sk_bytes"] == sk
              and P.SCHEMES[name].get("sk_derived") is True,
              f"sk {P.SCHEMES[name]['sk_bytes']}")
    # Classical comparators.
    check("tables/ed25519-64",
          P.SCHEMES["Ed25519"]["pk_bytes"] == 32
          and P.SCHEMES["Ed25519"]["sig_bytes"] == 64,
          "RFC 8032 section 7")
    check("tables/ecdsa-secp256k1-65",
          P.SCHEMES["ECDSA-secp256k1"]["pk_bytes"] == 33
          and P.SCHEMES["ECDSA-secp256k1"]["sig_bytes"] == 65,
          "r||s (64) + v (1); Wormhole VAA [65]byte")
    check("tables/ecdsa-p256-64",
          P.SCHEMES["ECDSA-P-256"]["pk_bytes"] == 33
          and P.SCHEMES["ECDSA-P-256"]["sig_bytes"] == 64,
          "raw r||s (32+32)")
    check("tables/schnorr-64",
          P.SCHEMES["Schnorr-secp256k1"]["sig_bytes"] == 64
          and P.SCHEMES["Schnorr-aggregated"]["sig_bytes"] == 64)
    # Threshold schemes: one signature, same size as single-party.
    check("tables/frost-64",
          P.SCHEMES["FROST-Ed25519"]["sig_bytes"] == 64
          and P.SCHEMES["FROST-Ed25519"]["kind"] == "threshold",
          "RFC 9591: (R, z), 32+32")
    check("tables/threshold-ecdsa-64",
          P.SCHEMES["Threshold-ECDSA-secp256k1"]["sig_bytes"] == 64
          and P.SCHEMES["Threshold-ECDSA-secp256k1"]["kind"] == "threshold")
    check("tables/threshold-mldsa-4627",
          P.SCHEMES["Threshold-ML-DSA-87"]["sig_bytes"] == 4627
          and P.SCHEMES["Threshold-ML-DSA-87"]["kind"] == "threshold",
          "verifies as ordinary ML-DSA-87")
    # Report-size formulas at the DON-31 quorum (11).
    b, _ = M.report_size_bytes("ECDSA-secp256k1", 11)
    check("tables/report-ecdsa-quorum11", b == 96 + 11 * 65,
          f"formula {b}")
    b, _ = M.report_size_bytes("ML-DSA-87", 11)
    check("tables/report-mldsa87-quorum11", b == 96 + 11 * 4627,
          f"formula {b}")
    b, _ = M.report_size_bytes("SLH-DSA-256f", 11)
    check("tables/report-slhdsa256f-quorum11", b == 96 + 11 * 49856,
          f"formula {b}")
    b, _ = M.report_size_bytes("FROST-Ed25519", 11)
    check("tables/report-frost-quorum11-constant", b == 96 + 64,
          f"formula {b} (one signature, quorum-independent)")
    b, _ = M.report_size_bytes("Threshold-ML-DSA-87", 11)
    check("tables/report-threshold-mldsa-quorum11-constant",
          b == 96 + 4627, f"formula {b}")
    bk, _ = M.report_size_bytes("ECDSA-secp256k1", 11, include_keys=True)
    check("tables/report-ecdsa-quorum11-with-keys",
          bk == 96 + 11 * (65 + 33), f"formula {bk}")
    # Quorum rules.
    check("tables/quorum-7-3", M.quorum_for_n(7) == 3)
    check("tables/quorum-19-7", M.quorum_for_n(19) == 7)
    check("tables/quorum-31-11", M.quorum_for_n(31) == 11)
    check("tables/quorum-pyth-3-of-5",
          P.MODEL_NETWORKS["Pyth-5"]["quorum"] == 3)
    check("tables/quorum-wormhole-13-of-19",
          P.MODEL_NETWORKS["Wormhole-19"]["quorum"] == 13)
    check("tables/quorum-xrpl-single",
          P.MODEL_NETWORKS["XRPL-single"]["quorum"] == 1)
    check("tables/schemes-count-17", len(P.SCHEMES) == 17)
    check("tables/designs-count-6", len(P.ORACLE_DESIGNS) == 6)
    check("tables/networks-count-6", len(P.MODEL_NETWORKS) == 6)
    for name, s in P.SCHEMES.items():
        check(f"tables/registry-flag-{name}",
              M.shor_vulnerable(s["assumption_class"])
              == s["shor_vulnerable"],
              f"class={s['assumption_class']}")
    check("tables/timing-label-source",
          P.TIMING_LABEL == REQUIRED_TIMING_LABEL)
    return all(ok for _, ok, _ in CHECKS)


def cross_check(results: dict) -> bool:
    """Recorded results vs recomputation from parameters.py."""
    print("--- cross-checks against results.json ---")
    start = len(CHECKS)
    # Signature sizes recomputed per scheme.
    table = M.sig_size_table()
    for scheme, entry in table.items():
        rec = results["sig_sizes"][scheme]
        check(f"xcheck/sig-{scheme}",
              rec["pk_bytes"] == entry["pk_bytes"]
              and rec["sk_bytes"] == entry["sk_bytes"]
              and rec["sig_bytes"] == entry["sig_bytes"]
              and rec["kind"] == entry["kind"],
              f"recorded {rec} vs recomputed {entry}")
    # Report sizes recomputed per network.
    for net, spec in P.MODEL_NETWORKS.items():
        q = spec["quorum"]
        rtable = M.report_size_table(q)
        recorded = results["report_sizes"][net]
        for scheme, entry in rtable.items():
            rec = recorded[scheme]
            check(f"xcheck/report-{net}-{scheme}",
                  rec["bytes"] == entry["bytes"]
                  and rec["bytes_with_keys"] == entry["bytes_with_keys"]
                  and rec["kind"] == entry["kind"],
                  f"recorded {rec['bytes']} vs recomputed {entry['bytes']}")
    # Scaling factors recomputed. Threshold schemes are 1x by
    # construction; per-signer schemes follow the report model.
    scaling = results["scaling_quorum_3_to_11"]
    check("xcheck/scaling-payload-11-over-3",
          abs(scaling["payload_growth_factor"] - 11 / 3) < 1e-12,
          f"recorded {scaling['payload_growth_factor']}")
    for scheme in P.SCHEMES:
        expected = M.scaling_factor_report(scheme, 3, 11)
        recorded = scaling["schemes"][scheme]
        check(f"xcheck/scaling-{scheme}",
              recorded is not None
              and abs(recorded - expected) < 1e-12,
              f"recorded {recorded} vs {expected}")
    for kind, basis in M.SCALING_BASIS.items():
        check(f"xcheck/scaling-basis-{kind}",
              results["scaling_basis"][kind] == basis,
              f"recorded {results['scaling_basis'].get(kind)!r}")
    # Assumption registry: recorded flags must match BOTH the
    # derivation and the parameter literals.
    for name, s in P.SCHEMES.items():
        rec = results["assumption_registry"][name]
        check(f"xcheck/assumption-shor-{name}",
              rec["shor_vulnerable"] == M.shor_vulnerable(s["assumption_class"])
              and rec["shor_vulnerable"] == s["shor_vulnerable"],
              f"class={s['assumption_class']}")
        check(f"xcheck/assumption-kind-{name}",
              rec["kind"] == s["kind"])
    # Toy-demo outcomes recorded in results.json.
    schnorr = results["demos"]["schnorr"]
    check("xcheck/schnorr-verify", schnorr["verify_ok"] is True)
    check("xcheck/schnorr-tampered-message",
          schnorr["tampered_message_verifies"] is False)
    check("xcheck/schnorr-wrong-key",
          schnorr["wrong_key_signature_verifies"] is False)
    check("xcheck/schnorr-tampered-sig",
          schnorr["tampered_signature_verifies"] is False)
    check("xcheck/schnorr-deterministic",
          schnorr["signature_deterministic"] is True)
    feed = results["demos"]["feed"]
    check("xcheck/feed-honest-accepted",
          feed["honest"]["accepted"] is True)
    check("xcheck/feed-honest-median-close",
          abs(feed["honest"]["median_price"] - feed["true_price"])
          / feed["true_price"] < 0.002,
          f"median {feed['honest']['median_price']} vs true "
          f"{feed['true_price']}")
    check("xcheck/feed-forged-dropped",
          feed["forged_price_tamper"]["n_bad_signature"] == 1)
    check("xcheck/feed-forged-still-accepted",
          feed["forged_price_tamper"]["accepted"] is True)
    # Price-only / timestamp-only tampering: the field is changed
    # while the signed message is left alone, so the aggregator's
    # reconstructed message disagrees with the signed one and the
    # observation must be dropped, with the quorum still accepting
    # the feed on the remaining distinct signers.
    check("xcheck/feed-price-only-tamper-dropped",
          feed["price_only_tamper"]["n_bad_signature"] == 1)
    check("xcheck/feed-price-only-tamper-still-accepted",
          feed["price_only_tamper"]["accepted"] is True)
    check("xcheck/feed-timestamp-only-tamper-dropped",
          feed["timestamp_only_tamper"]["n_bad_signature"] == 1)
    check("xcheck/feed-timestamp-only-tamper-still-accepted",
          feed["timestamp_only_tamper"]["accepted"] is True)
    # Duplicate-signer quorum stuffing: five copies of one valid
    # observation count as one distinct signer, so quorum 5 is
    # not reached and the feed is rejected.
    check("xcheck/feed-duplicate-signer-rejected",
          feed["duplicate_signer"]["accepted"] is False
          and feed["duplicate_signer"]["n_distinct_signers"] == 1)
    check("xcheck/feed-duplicate-signer-counted-once",
          feed["duplicate_signer"]["n_valid_fresh"] == 1
          and feed["duplicate_signer"]["n_duplicate_signer"] == 4)
    check("xcheck/feed-below-quorum-rejected",
          feed["below_quorum"]["accepted"] is False)
    check("xcheck/feed-stale-rejected",
          feed["stale"]["accepted"] is False
          and feed["stale"]["n_stale"] == 7)
    check("xcheck/feed-fallback-accepted",
          feed["fallback"]["accepted"] is True)
    check("xcheck/feed-fallback-distinct-signers",
          feed["fallback"]["n_distinct_signers"] == 7)
    check("xcheck/feed-fallback-keys-distinct-from-primary",
          feed["fallback_keys_distinct_from_primary"] is True)
    tl = results["demos"]["timelock"]
    check("xcheck/timelock-early-rejected",
          tl["apply_at_early_rejected"] is True)
    check("xcheck/timelock-on-time-accepted",
          tl["apply_at_delay_accepted"] is True)
    dlp = results["demos"]["dlp"]
    check("xcheck/dlp-recovered",
          dlp["dlp_recovered_equals_secret"] is True)
    check("xcheck/dlp-beyond-bound-not-found",
          dlp["dlp_beyond_bound_found"] is None)
    # Migration costs recomputed.
    for net, spec in P.MODEL_NETWORKS.items():
        costs = M.migration_costs(spec["quorum"])
        recorded = results["migration_costs"][net]
        for scheme, entry in costs.items():
            check(f"xcheck/migration-{net}-{scheme}",
                  recorded[scheme]["calldata_gas_at_16_per_byte"]
                  == entry["calldata_gas_at_16_per_byte"])
            for scenario in P.UPDATE_SCENARIOS:
                check(f"xcheck/migration-daily-{net}-{scheme}-{scenario}",
                      recorded[scheme]["daily_gas"][scenario]
                      == entry["daily_gas"][scenario])
    # Staleness exposure recomputed.
    check("xcheck/staleness-60", results["staleness_exposure"]["60"] == 60)
    check("xcheck/staleness-3600",
          results["staleness_exposure"]["3600"] == 3600)
    # Published anchors recorded in results.json (claim pointers
    # for the compound claims C01, C02, C03).
    anchors = results["anchors"]
    check("xcheck/anchor-mldsa87-sig",
          anchors["ml_dsa_87_signature_bytes"]["bytes"] == 4627)
    check("xcheck/anchor-slhdsa128s-sig",
          anchors["slh_dsa_128s_signature_bytes"]["bytes"] == 7856)
    check("xcheck/anchor-ed25519-sig",
          anchors["ed25519_signature_bytes"]["bytes"] == 64)
    check("xcheck/anchor-ecdsa-secp256k1-sig",
          anchors["ecdsa_secp256k1_signature_bytes"]["bytes"] == 65)
    check("xcheck/anchor-frost-sig",
          anchors["frost_ed25519_signature_bytes"]["bytes"] == 64)
    # Timing labels: recorded label and source label vs the anchor.
    check("xcheck/timing-label-source",
          P.TIMING_LABEL == REQUIRED_TIMING_LABEL)
    check("xcheck/timing-label",
          results["timing_label"] == REQUIRED_TIMING_LABEL)
    return all(ok for _, ok, _ in CHECKS[start:])


def compute_rankings(timings: dict) -> dict:
    """Fastest/slowest toy-model operation by median wall clock.

    Reused by scripts/check_narrative.py so the reports' ranking
    claims are recomputed from the committed timings, never hardcoded.
    """
    order = sorted(
        ({"op": op, "median_ms": v["median_ms"]}
         for op, v in timings.items()),
        key=lambda e: e["median_ms"],
    )
    return {"fastest": order[0], "slowest": order[-1], "order": order}


# ---------------------------------------------------------------------------
# Timing helpers
# ---------------------------------------------------------------------------

def _time_op(fn, reps: int) -> dict:
    samples = []
    for _ in range(reps):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return {
        "reps": reps,
        "samples_ms": samples,
        "median_ms": statistics.median(samples),
        "min_ms": min(samples),
        "max_ms": max(samples),
    }


def measure_timings() -> dict:
    cfg = P.TOY_CONFIG
    timings: dict = {}
    sk, pk = D.toy_keypair(1)
    msg = b"BTC/USD 97412.50 @ 1700000000"
    sig = D.toy_sign(sk, msg)
    timings["schnorr_sign"] = _time_op(
        lambda: D.toy_sign(sk, msg), cfg["schnorr_reps"])
    timings["schnorr_verify"] = _time_op(
        lambda: D.toy_verify(pk, msg, sig), cfg["schnorr_reps"])
    timings["feed_aggregate_7"] = _time_op(
        lambda: D.aggregate_feed(
            D.make_observations(7, cfg["feed_true_price"],
                                cfg["feed_seed"]),
            cfg["feed_quorum"], 1_700_000_030, cfg["heartbeat_s"]),
        cfg["feed_reps"])
    timings["feed_aggregate_31"] = _time_op(
        lambda: D.aggregate_feed(
            D.make_observations(31, cfg["feed_true_price"],
                                cfg["feed_seed"]),
            11, 1_700_000_030, cfg["heartbeat_s"]),
        cfg["feed_reps"])
    timings["dlp_bruteforce_1013"] = _time_op(
        lambda: D.dlp_bruteforce(pk, D.GROUP_Q), cfg["dlp_reps"])
    return timings


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------

def build_results() -> dict:
    cfg = P.TOY_CONFIG
    report_sizes = {}
    for net, spec in P.MODEL_NETWORKS.items():
        report_sizes[net] = M.report_size_table(spec["quorum"])
    scaling = {
        "payload_growth_factor": M.payload_growth_factor(3, 11),
        "schemes": {
            scheme: M.scaling_factor_report(scheme, 3, 11)
            for scheme in P.SCHEMES
        },
    }
    return {
        "sig_sizes": M.sig_size_table(),
        "report_sizes": report_sizes,
        "scaling_quorum_3_to_11": scaling,
        "scaling_basis": dict(M.SCALING_BASIS),
        "anchors": {
            "ml_dsa_87_signature_bytes": {
                "bytes": P.SCHEMES["ML-DSA-87"]["sig_bytes"],
                "basis": "FIPS 204 Table 2 (verified live 2 Dec 2026)",
            },
            "slh_dsa_128s_signature_bytes": {
                "bytes": P.SCHEMES["SLH-DSA-128s"]["sig_bytes"],
                "basis": "FIPS 205 Table 2 (verified live 2 Dec 2026)",
            },
            "ed25519_signature_bytes": {
                "bytes": P.SCHEMES["Ed25519"]["sig_bytes"],
                "basis": "RFC 8032 section 7",
            },
            "ecdsa_secp256k1_signature_bytes": {
                "bytes": P.SCHEMES["ECDSA-secp256k1"]["sig_bytes"],
                "basis": "r||s (64) + v (1); Wormhole VAA [65]byte",
            },
            "frost_ed25519_signature_bytes": {
                "bytes": P.SCHEMES["FROST-Ed25519"]["sig_bytes"],
                "basis": "RFC 9591 Appendix A: (R, z), 32+32 bytes",
            },
        },
        "assumption_registry": M.assumption_registry(),
        "migration_costs": {
            net: M.migration_costs(spec["quorum"])
            for net, spec in P.MODEL_NETWORKS.items()
        },
        "staleness_exposure": M.staleness_exposure(),
        "demos": {
            "schnorr": D.schnorr_demo(),
            "feed": D.feed_demo(),
            "timelock": D.timelock_demo(),
            "dlp": D.dlp_demo(cfg["dlp_node"]),
        },
        "oracle_designs": {
            name: {
                "signing_offchain": d["signing_offchain"],
                "signing_onchain": d["signing_onchain"],
                "quorum_rule": d["quorum_rule"],
                "aggregation": d["aggregation"],
                "freshness": d["freshness"],
                "gap": d["gap"],
            }
            for name, d in P.ORACLE_DESIGNS.items()
        },
        "timing_label": P.TIMING_LABEL,
        "labels": {
            "sig_sizes": "SECONDARY: figures from the standard or "
                         "specification named in model/parameters.py; "
                         "not measured here",
            "report_sizes": "COMPUTED-FROM-PUBLISHED: arithmetic on "
                            "published anchors and the pack's report "
                            "model; not new measurements",
            "demos": "MEASURED (outcomes): toy models run locally; "
                     "deterministic, no wall clock involved",
            "timings": "MEASURED (wall clock): see outputs/timings.json; "
                       "toy models only, NOT production performance",
        },
    }


def sizes_table_text(results: dict) -> str:
    lines = [
        "Oracle signature and report sizes (bytes; from published parameters)",
        "=====================================================================",
        "",
        "Signature sizes are the published figures (FIPS 204 Table 2,",
        "FIPS 205 Table 2, RFC 8032, RFC 9591, Wormhole VAA). Report size",
        "= 96-byte header + one signature per signer in the quorum",
        "(per-signer schemes) or one signature total (threshold /",
        "aggregated schemes). Public keys are assumed registered in the",
        "on-chain configuration and are NOT in the per-report bytes;",
        "the with-keys column adds them: quorum x pk_bytes for",
        "per-signer schemes, or one pk_bytes for threshold /",
        "aggregated schemes.",
        "",
    ]
    header = f"{'scheme':<28}{'pk':>8}{'sk':>8}{'sig':>8}  kind"
    lines.append(header)
    lines.append("-" * len(header))
    for scheme in P.SCHEMES:
        entry = results["sig_sizes"][scheme]
        lines.append(f"{scheme:<28}{entry['pk_bytes']:>8,}"
                     f"{entry['sk_bytes']:>8,}{entry['sig_bytes']:>8,}  "
                     f"{entry['kind']}")
    lines.append("")
    lines.append("Report sizes by network (quorum in brackets):")
    for net, spec in P.MODEL_NETWORKS.items():
        lines.append(f"  {net} (quorum {spec['quorum']}):")
        for scheme in P.SCHEMES:
            entry = results["report_sizes"][net][scheme]
            lines.append(f"    {scheme:<28}{entry['bytes']:>10,} bytes "
                         f"({entry['bytes_with_keys']:,} with keys)")
    lines.append("")
    lines.append("Scaling from quorum 3 to quorum 11 (total report):")
    for scheme in P.SCHEMES:
        factor = results["scaling_quorum_3_to_11"]["schemes"][scheme]
        lines.append(f"  {scheme:<28}x{factor:.4f}")
    lines.append(
        "  signature payload alone grows x3.6667 (11/3) for per-signer "
        "schemes; the 96-byte header dilutes the total-report growth.")
    lines.append("")
    lines.append("Scaling bases:")
    for kind, basis in results["scaling_basis"].items():
        lines.append(f"  {kind}: {basis}")
    lines.append("")
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: python3 model/run.py <outdir>")
        return 2
    outdir = Path(argv[1])
    outdir.mkdir(parents=True, exist_ok=True)
    print("=== oracle quantum-exposure benchmark ===")
    print(f"python: {sys.version.split()[0]}")
    print("")

    print("--- 1. compute signature/report-size tables from published parameters ---")
    results = build_results()
    (outdir / "results.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n")
    (outdir / "sizes_table.txt").write_text(sizes_table_text(results))
    print("wrote results.json, sizes_table.txt")
    print("")

    print("--- 2. run toy-model demos (deterministic outcomes) ---")
    schnorr = results["demos"]["schnorr"]
    print(f"toy schnorr: verify={schnorr['verify_ok']} "
          f"tampered_msg={schnorr['tampered_message_verifies']} "
          f"wrong_key={schnorr['wrong_key_signature_verifies']} "
          f"tampered_sig={schnorr['tampered_signature_verifies']}")
    feed = results["demos"]["feed"]
    print(f"feed honest: accepted={feed['honest']['accepted']} "
          f"median={feed['honest']['median_price']} "
          f"(true {feed['true_price']})")
    print(f"feed forged: bad_sig={feed['forged_price_tamper']['n_bad_signature']} "
          f"accepted={feed['forged_price_tamper']['accepted']}")
    print(f"feed price-only tamper: bad_sig={feed['price_only_tamper']['n_bad_signature']} "
          f"accepted={feed['price_only_tamper']['accepted']}")
    print(f"feed timestamp-only tamper: bad_sig={feed['timestamp_only_tamper']['n_bad_signature']} "
          f"accepted={feed['timestamp_only_tamper']['accepted']}")
    print(f"feed duplicate signer: distinct={feed['duplicate_signer']['n_distinct_signers']} "
          f"accepted={feed['duplicate_signer']['accepted']}")
    print(f"feed below-quorum: accepted={feed['below_quorum']['accepted']}")
    print(f"feed stale: accepted={feed['stale']['accepted']} "
          f"stale={feed['stale']['n_stale']}")
    print(f"feed fallback: accepted={feed['fallback']['accepted']}")
    tl = results["demos"]["timelock"]
    print(f"timelock: early_rejected={tl['apply_at_early_rejected']} "
          f"on_time={tl['apply_at_delay_accepted']}")
    dlp = results["demos"]["dlp"]
    print(f"toy DLP: recovered={dlp['dlp_recovered']} "
          f"secret={dlp['secret']} equals={dlp['dlp_recovered_equals_secret']}")
    print("")

    print("--- 3. measure toy-model timings (wall clock, snapshot only) ---")
    timings = measure_timings()
    for op, stats in timings.items():
        print(f"{op}: median {stats['median_ms']:.3f} ms "
              f"(reps {stats['reps']})")
    (outdir / "timings.json").write_text(json.dumps(
        {"timings": timings,
         "rankings": compute_rankings(timings),
         "label": P.TIMING_LABEL}, indent=2, sort_keys=True) + "\n")
    provenance = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "pack": "oracle quantum-exposure migration evidence pack",
    }
    (outdir / "provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    print("wrote timings.json, provenance.json")
    print("")

    ok_tables = check_parameter_tables()
    print("")
    ok_xcheck = cross_check(results)
    print("")
    n_total = len(CHECKS)
    n_pass = sum(1 for _, ok, _ in CHECKS if ok)
    if ok_tables and ok_xcheck and n_pass == n_total:
        print(f"RESULT: all {n_total} checks PASSED")
        return 0
    print(f"RESULT: FAIL — {n_total - n_pass} of {n_total} checks FAILED")
    for name, ok, detail in CHECKS:
        if not ok:
            print(f"  FAILED: {name} — {detail}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
