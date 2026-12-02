"""KAT-style self-tests for the oracle toy models.

Deterministic: PASS/FAIL counts only, no timings, no wall clock, no
absolute paths. The log written to outputs/kat_selftest.log is
byte-compared across runs by scripts/clean_reproduce.sh.

Usage: python3 model/selftest.py > outputs/kat_selftest.log
Exit 0 iff every test passes.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import oracle_demo as D  # noqa: E402
import oracle_models as M  # noqa: E402
import parameters as P  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))


def main() -> int:
    print("=== oracle toy-model self-tests ===")
    print("")

    # --- 1. Toy Schnorr: valid signature verifies, forgeries fail ---
    schnorr = D.schnorr_demo()
    check("schnorr/valid-signature-verifies", schnorr["verify_ok"])
    check("schnorr/tampered-message-fails",
          not schnorr["tampered_message_verifies"])
    check("schnorr/wrong-key-signature-fails",
          not schnorr["wrong_key_signature_verifies"])
    check("schnorr/tampered-signature-fails",
          not schnorr["tampered_signature_verifies"])
    check("schnorr/signature-deterministic",
          schnorr["signature_deterministic"])
    check("schnorr/group-order-1013",
          schnorr["group_order"] == 1013
          and schnorr["group_prime"] == 2027,
          f"p={schnorr['group_prime']} q={schnorr['group_order']}")
    # A second keypair signs and verifies independently.
    sk2, pk2 = D.toy_keypair(2)
    msg2 = b"ETH/USD 3120.00 @ 1700000000"
    check("schnorr/second-keypair-verifies",
          D.toy_verify(pk2, msg2, D.toy_sign(sk2, msg2)))
    sk1, _ = D.toy_keypair(1)
    check("schnorr/cross-key-verification-fails",
          not D.toy_verify(pk2, msg2, D.toy_sign(sk1, msg2)),
          "node 1's signature must not verify under node 2's key")

    # --- 2. Feed aggregation: median, quorum, forgery, staleness ---
    feed = D.feed_demo()
    check("feed/honest-accepted", feed["honest"]["accepted"])
    check("feed/honest-median-close-to-true",
          abs(feed["honest"]["median_price"] - feed["true_price"])
          / feed["true_price"] < 0.002,
          f"median={feed['honest']['median_price']} "
          f"true={feed['true_price']}")
    check("feed/outlier-absorbed-by-median",
          feed["honest"]["median_price"] < feed["true_price"] * 1.002,
          "a 10x outlier price must not move the median")
    check("feed/forged-observation-dropped",
          feed["forged_price_tamper"]["n_bad_signature"] == 1)
    check("feed/forged-feed-still-accepted-on-quorum",
          feed["forged_price_tamper"]["accepted"])
    check("feed/price-only-tamper-dropped",
          feed["price_only_tamper"]["n_bad_signature"] == 1
          and feed["price_only_tamper"]["accepted"],
          "changing only the price field must fail the "
          "reconstructed-message verification")
    check("feed/timestamp-only-tamper-dropped",
          feed["timestamp_only_tamper"]["n_bad_signature"] == 1
          and feed["timestamp_only_tamper"]["accepted"],
          "changing only the timestamp field must fail the "
          "reconstructed-message verification")
    check("feed/duplicate-signer-rejected",
          not feed["duplicate_signer"]["accepted"]
          and feed["duplicate_signer"]["n_distinct_signers"] == 1,
          "five copies of one key must not reach a quorum of 5")
    check("feed/duplicate-signer-counted-once",
          feed["duplicate_signer"]["n_valid_fresh"] == 1
          and feed["duplicate_signer"]["n_duplicate_signer"] == 4)
    check("feed/fallback-uses-distinct-keys",
          feed["fallback_keys_distinct_from_primary"],
          "fallback keys must differ from the primary keys")
    check("feed/below-quorum-rejected",
          not feed["below_quorum"]["accepted"])
    check("feed/stale-rejected",
          not feed["stale"]["accepted"]
          and feed["stale"]["n_stale"] == 7)
    check("feed/fallback-accepted-when-fresh",
          feed["fallback"]["accepted"])
    check("feed/fallback-median-close-to-true",
          abs(feed["fallback"]["median_price"] - feed["true_price"])
          / feed["true_price"] < 0.002)

    # --- 3. Timelock ---
    tl = D.timelock_demo()
    check("timelock/early-apply-rejected", tl["apply_at_early_rejected"])
    check("timelock/on-time-apply-accepted", tl["apply_at_delay_accepted"])
    check("timelock/early-blocked", tl["early_apply_blocked"])
    check("timelock/apply-boundary-exact",
          D.timelock_apply(1_700_000_000, 1_700_003_600, 3600))
    check("timelock/apply-one-second-early",
          not D.timelock_apply(1_700_000_000, 1_700_003_599, 3600))

    # --- 4. Toy discrete log ---
    dlp = D.dlp_demo(P.TOY_CONFIG["dlp_node"])
    check("toy-dlp/recovered-equals-secret",
          dlp["dlp_recovered_equals_secret"],
          f"recovered={dlp['dlp_recovered']} "
          f"secret={dlp['secret']}")
    check("toy-dlp/beyond-bound-not-found",
          dlp["dlp_beyond_bound_found"] is None)
    check("toy-dlp/secret-within-group-order",
          1 <= dlp["secret"] < dlp["group_order"])

    # --- 5. Signature-size formulas against published anchors ---
    check("formula/mldsa-44-sig-2420",
          P.SCHEMES["ML-DSA-44"]["sig_bytes"] == 2420)
    check("formula/mldsa-65-sig-3309",
          P.SCHEMES["ML-DSA-65"]["sig_bytes"] == 3309)
    check("formula/mldsa-87-sig-4627",
          P.SCHEMES["ML-DSA-87"]["sig_bytes"] == 4627)
    check("formula/slhdsa-128s-sig-7856",
          P.SCHEMES["SLH-DSA-128s"]["sig_bytes"] == 7856)
    check("formula/slhdsa-256f-sig-49856",
          P.SCHEMES["SLH-DSA-256f"]["sig_bytes"] == 49856)
    check("formula/ed25519-sig-64",
          P.SCHEMES["Ed25519"]["sig_bytes"] == 64)
    check("formula/ecdsa-secp256k1-sig-65",
          P.SCHEMES["ECDSA-secp256k1"]["sig_bytes"] == 65)
    check("formula/frost-sig-64-equals-ed25519",
          P.SCHEMES["FROST-Ed25519"]["sig_bytes"]
          == P.SCHEMES["Ed25519"]["sig_bytes"] == 64)
    # Report sizes: per-signer grows with quorum, threshold does not.
    check("formula/report-ecdsa-quorum3",
          M.report_size_bytes("ECDSA-secp256k1", 3)[0] == 96 + 3 * 65)
    check("formula/report-ecdsa-quorum11",
          M.report_size_bytes("ECDSA-secp256k1", 11)[0] == 96 + 11 * 65)
    check("formula/report-mldsa87-quorum11",
          M.report_size_bytes("ML-DSA-87", 11)[0] == 96 + 11 * 4627)
    check("formula/report-frost-constant-in-quorum",
          M.report_size_bytes("FROST-Ed25519", 3)[0]
          == M.report_size_bytes("FROST-Ed25519", 11)[0] == 96 + 64)
    check("formula/report-threshold-mldsa-constant-in-quorum",
          M.report_size_bytes("Threshold-ML-DSA-87", 3)[0]
          == M.report_size_bytes("Threshold-ML-DSA-87", 11)[0]
          == 96 + 4627)
    check("formula/report-slhdsa256f-quorum11",
          M.report_size_bytes("SLH-DSA-256f", 11)[0] == 96 + 11 * 49856)
    check("formula/quorum-7-3", M.quorum_for_n(7) == 3)
    check("formula/quorum-31-11", M.quorum_for_n(31) == 11)
    check("formula/scaling-payload-11-over-3",
          abs(M.payload_growth_factor(3, 11) - 11 / 3) < 1e-12)
    check("formula/scaling-threshold-1x",
          M.scaling_factor_report("FROST-Ed25519", 3, 11) == 1.0)
    check("formula/scaling-ecdsa-total-report",
          abs(M.scaling_factor_report("ECDSA-secp256k1", 3, 11)
              - (96 + 11 * 65) / (96 + 3 * 65)) < 1e-12)

    # --- 6. Assumption registry: derivation matches the literals ---
    reg = M.assumption_registry()
    for name, entry in reg.items():
        literal = P.SCHEMES[name]["shor_vulnerable"]
        check(f"registry/{name}-shor-flag-agrees",
              entry["shor_vulnerable"] == literal,
              f"class={entry['assumption_class']}")
    check("registry/discrete-log-systems-vulnerable",
          all(reg[s]["shor_vulnerable"]
              for s in ("ECDSA-secp256k1", "ECDSA-P-256", "Ed25519",
                        "Schnorr-secp256k1", "FROST-Ed25519",
                        "Threshold-ECDSA-secp256k1",
                        "Schnorr-aggregated")))
    check("registry/hash-lattice-systems-safe",
          not any(reg[s]["shor_vulnerable"]
                  for s in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
                            "SLH-DSA-128s", "SLH-DSA-128f",
                            "SLH-DSA-192s", "SLH-DSA-192f",
                            "SLH-DSA-256s", "SLH-DSA-256f",
                            "Threshold-ML-DSA-87")))
    check("registry/mldsa-kind-per-signer",
          reg["ML-DSA-87"]["kind"] == "per-signer")
    check("registry/frost-kind-threshold",
          reg["FROST-Ed25519"]["kind"] == "threshold")

    # --- 7. Wrong-assumption-label detection (the registry must catch it) ---
    mutated = dict(reg["Ed25519"])
    mutated["assumption_class"] = "hash"
    caught = M.shor_vulnerable(mutated["assumption_class"]) != \
        P.SCHEMES["Ed25519"]["shor_vulnerable"]
    check("registry/wrong-label-caught", caught,
          "Ed25519 relabelled as hash-based is caught by the derivation")

    print("")
    n_pass = sum(1 for _, ok, _ in RESULTS if ok)
    n_total = len(RESULTS)
    if n_pass == n_total:
        print(f"RESULT: all {n_total} KAT self-tests PASSED")
        return 0
    print(f"RESULT: FAIL — {n_total - n_pass} of {n_total} self-tests FAILED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
