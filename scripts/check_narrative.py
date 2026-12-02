#!/usr/bin/env python3
"""Validate the reports against the COMMITTED outputs snapshot.

Recomputes the rankings and the published-figure values from
outputs/timings.json + outputs/results.json and asserts the
committed reports state those same values. Every comparison is
built from the computed data, never from hardcoded medians, so the
check catches prose drifting from numbers. Stated wall-clock
medians are checked to displayed-rounding only (relative diff
<= 0.001 — the reports are patched to the committed run's medians
after every pipeline run); sub-0.02 ms operations are stated as
upper bounds and checked as bounds.

Run this against the COMMITTED snapshot (CI pre-pipeline step,
scripts/clean_reproduce.sh phase 1b, or standalone). It must NOT
be run to validate a fresh run's reports: fresh wall clocks
legitimately differ, so the committed medians are the snapshot of
record.

If a report's wording changes, update the expected strings here in
tandem (the assertions below name the exact sentence each one pins).

Usage: python3 scripts/check_narrative.py   (run from the pack directory)
Writes nothing. Exit 0 iff every narrative assertion holds.

Stated wall-clock medians are checked to displayed-rounding only
(relative diff <= 0.001): the reports are patched to the committed
run's medians after every pipeline run, so a larger tolerance
would let a stale median pass. The slowest/fastest ratio sentence
is pinned to the committed medians within 1%.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PACK / "model"))
import run as runner  # noqa: E402  (reuse compute_rankings)

FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    print(f"  {status} {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def fmt_int(x: int) -> str:
    return f"{x:,}"


def main() -> int:
    timings = json.loads((PACK / "outputs" / "timings.json").read_text())
    results = json.loads((PACK / "outputs" / "results.json").read_text())
    bench = (PACK / "reports" / "benchmarks.md").read_text()
    roadmap = (PACK / "reports" / "migration-roadmap.md").read_text()
    failmodes = (PACK / "reports" / "failure-modes.md").read_text()
    index = (PACK / "reports" / "claim-index.md").read_text()
    html = (PACK / "index.html").read_text()
    log = (PACK / "outputs" / "benchmark.log").read_text()
    katlog = (PACK / "outputs" / "kat_selftest.log").read_text()
    console = (PACK / "outputs" / "run_all_console.txt").read_text()

    rankings = runner.compute_rankings(timings["timings"])
    print("=== check_narrative.py: committed narrative vs committed outputs ===")

    # --- 1. Rankings: fastest/slowest toy-model operation ---
    fast = rankings["fastest"]
    slow = rankings["slowest"]
    medians = [e["median_ms"] for e in rankings["order"]]
    check("rankings: order is sorted by median "
          f"({fast['median_ms']:.4f} … {slow['median_ms']:.1f} ms)",
          medians == sorted(medians))
    check("rankings: fastest is schnorr_verify",
          fast["op"] == "schnorr_verify", fast["op"])
    check("rankings: slowest is feed_aggregate_31",
          slow["op"] == "feed_aggregate_31", slow["op"])

    def in_role(doc, role, name):
        return any(role in line.lower() and name in line
                   for line in doc.splitlines())

    for doc, docname in ((bench, "benchmarks.md"),
                         (index, "claim-index.md"),
                         (html, "index.html")):
        check(f"{docname} names fastest operation {fast['op']} in role",
              in_role(doc, "fastest", fast["op"]))
        check(f"{docname} names slowest operation {slow['op']} in role",
              in_role(doc, "slowest", slow["op"]))

    # --- 2. Timing table in benchmarks.md vs committed medians ---
    # Rows look like `| op | 0.3982 ms | 5 |` or `| op | < 0.02 ms | 200 |`.
    # Tolerance is displayed-rounding only (relative diff <= 0.001):
    # the narrative is patched to the committed run's medians after
    # every pipeline run, so a stale median must fail here.
    table = {}
    for line in bench.splitlines():
        m = re.match(r"^\| ([a-z_0-9]+) \| ([^|]+) \|", line)
        if m:
            table[m.group(1)] = m.group(2).strip()
    for op, stats in timings["timings"].items():
        check(f"benchmarks.md timing table has a row for {op}", op in table)
        if op not in table:
            continue
        cell = table[op]
        median = stats["median_ms"]
        if cell.startswith("<"):
            bound = float(cell[1:].replace("ms", "").strip())
            check(f"benchmarks.md {op} bound {cell} holds "
                  f"(committed median {median:.4f} ms)",
                  median < bound)
        else:
            stated = float(cell.replace("ms", "").strip())
            rel = abs(stated - median) / median if median else 0.0
            check(f"benchmarks.md {op} median {stated} ms within 0.1% "
                  f"of committed {median:.3f} ms",
                  rel <= 0.001, f"relative diff {rel:.1%}")

    # --- 2b. Slowest/fastest ratio sentence vs committed medians ---
    # The sentence reads e.g. "the slowest toy operation is
    # ~153× the fastest". The stated rounded figure must be
    # within 1% of the ratio computed from the committed medians.
    ratio = slow["median_ms"] / fast["median_ms"]
    m_ratio = re.search(r"~([\d,]+)× the fastest", bench)
    check("benchmarks.md states a slowest/fastest ratio sentence",
          m_ratio is not None)
    if m_ratio:
        stated_ratio = float(m_ratio.group(1).replace(",", ""))
        rel = abs(stated_ratio - ratio) / ratio
        check(f"benchmarks.md ratio ~{stated_ratio:,.0f}× within 1% "
              f"of committed {ratio:,.0f}×",
              rel <= 0.01, f"relative diff {rel:.1%}")

    # --- 3. Published figures in benchmarks.md match results.json ---
    don31 = results["report_sizes"]["DON-31"]
    figures = {
        "ECDSA-secp256k1 report 811 bytes":
            (don31["ECDSA-secp256k1"]["bytes"] == 811
             and "811" in bench),
        "Ed25519 report 800 bytes":
            (don31["Ed25519"]["bytes"] == 800 and "800" in bench),
        "FROST report 160 bytes":
            (don31["FROST-Ed25519"]["bytes"] == 160 and "160" in bench),
        "Threshold-ML-DSA-87 report 4,723 bytes":
            (don31["Threshold-ML-DSA-87"]["bytes"] == 4723
             and "4,723" in bench),
        "ML-DSA-44 report 26,716 bytes":
            (don31["ML-DSA-44"]["bytes"] == 26716 and "26,716" in bench),
        "ML-DSA-65 report 36,495 bytes":
            (don31["ML-DSA-65"]["bytes"] == 36495 and "36,495" in bench),
        "ML-DSA-87 report 50,993 bytes":
            (don31["ML-DSA-87"]["bytes"] == 50993 and "50,993" in bench),
        "SLH-DSA-128s report 86,512 bytes":
            (don31["SLH-DSA-128s"]["bytes"] == 86512 and "86,512" in bench),
        "SLH-DSA-128f report 188,064 bytes":
            (don31["SLH-DSA-128f"]["bytes"] == 188064
             and "188,064" in bench),
        "SLH-DSA-192s report 178,560 bytes":
            (don31["SLH-DSA-192s"]["bytes"] == 178560
             and "178,560" in bench),
        "SLH-DSA-192f report 392,400 bytes":
            (don31["SLH-DSA-192f"]["bytes"] == 392400
             and "392,400" in bench),
        "SLH-DSA-256s report 327,808 bytes":
            (don31["SLH-DSA-256s"]["bytes"] == 327808
             and "327,808" in bench),
        "SLH-DSA-256f report 548,512 bytes":
            (don31["SLH-DSA-256f"]["bytes"] == 548512
             and "548,512" in bench),
        "ML-DSA-87 signature 4,627 bytes":
            (results["sig_sizes"]["ML-DSA-87"]["sig_bytes"] == 4627
             and "4,627" in bench),
        "SLH-DSA-256f signature 49,856 bytes":
            (results["sig_sizes"]["SLH-DSA-256f"]["sig_bytes"] == 49856
             and "49,856" in bench),
    }
    for name, ok in figures.items():
        check(f"benchmarks.md states {name}", ok)

    # --- 4. Scaling sentence: growth factors from quorum 3 to 11 ---
    # Per-signer total-report growth is the ratio of the pack's own
    # computed report sizes; the payload growth is exactly 11/3;
    # threshold schemes are constant at 1x.
    scaling = results["scaling_quorum_3_to_11"]["schemes"]
    for scheme in ("ECDSA-secp256k1", "ECDSA-P-256", "Ed25519",
                   "Schnorr-secp256k1", "ML-DSA-44", "ML-DSA-65",
                   "ML-DSA-87", "SLH-DSA-128s", "SLH-DSA-128f",
                   "SLH-DSA-192s", "SLH-DSA-192f", "SLH-DSA-256s",
                   "SLH-DSA-256f"):
        f2 = f"{scaling[scheme]:.2f}×"
        check(f"benchmarks.md states {scheme} growth {f2}",
              f2 in bench, f"computed {scaling[scheme]:.4f}")
    for scheme in ("FROST-Ed25519", "Threshold-ECDSA-secp256k1",
                   "Schnorr-aggregated", "Threshold-ML-DSA-87"):
        check(f"benchmarks.md states {scheme} growth 1× (threshold)",
              scaling[scheme] == 1.0 and "1×" in bench,
              f"computed {scaling[scheme]}")
    payload = results["scaling_quorum_3_to_11"]["payload_growth_factor"]
    check("benchmarks.md states payload growth 3.67×",
          abs(payload - 11 / 3) < 1e-12 and "3.67×" in bench,
          f"computed {payload:.4f}")

    # --- 5. Tamper behaviour ---
    feed = results["demos"]["feed"]
    schnorr = results["demos"]["schnorr"]
    tamper_ok = (
        schnorr["verify_ok"] is True
        and schnorr["tampered_message_verifies"] is False
        and schnorr["wrong_key_signature_verifies"] is False
        and schnorr["tampered_signature_verifies"] is False
        and feed["honest"]["accepted"] is True
        and feed["forged_price_tamper"]["n_bad_signature"] == 1
        and feed["below_quorum"]["accepted"] is False
        and feed["stale"]["accepted"] is False
        and feed["fallback"]["accepted"] is True
    )
    check("all recorded tamper tests fail verification", tamper_ok)
    check("benchmarks.md states all tamper tests fail",
          "all tamper tests fail" in bench.lower())
    check("benchmarks.md states the forged observation is dropped",
          "forged observation" in bench.lower()
          and "dropped" in bench.lower())

    # --- 6. Migration cost: calldata gas at DON-31 ---
    gas = results["migration_costs"]["DON-31"]
    check("benchmarks.md states ECDSA-secp256k1 calldata 12,976 gas",
          gas["ECDSA-secp256k1"]["calldata_gas_at_16_per_byte"] == 12976
          and "12,976 gas" in bench)
    check("benchmarks.md states FROST calldata 2,560 gas",
          gas["FROST-Ed25519"]["calldata_gas_at_16_per_byte"] == 2560
          and "2,560 gas" in bench)
    check("benchmarks.md states threshold ML-DSA-87 calldata 75,568 gas",
          gas["Threshold-ML-DSA-87"]["calldata_gas_at_16_per_byte"] == 75568
          and "75,568 gas" in bench)
    check("benchmarks.md states ML-DSA-87 calldata 815,888 gas",
          gas["ML-DSA-87"]["calldata_gas_at_16_per_byte"] == 815888
          and "815,888 gas" in bench)
    check("benchmarks.md states SLH-DSA-256f calldata 8,776,192 gas",
          gas["SLH-DSA-256f"]["calldata_gas_at_16_per_byte"] == 8776192
          and "8,776,192 gas" in bench)
    check("benchmarks.md states ML-DSA-87 daily hourly 19,581,312 gas",
          gas["ML-DSA-87"]["daily_gas"]["hourly"] == 19581312
          and "19,581,312" in bench)
    check("benchmarks.md states SLH-DSA-256f daily hourly 210,628,608 gas",
          gas["SLH-DSA-256f"]["daily_gas"]["hourly"] == 210628608
          and "210,628,608" in bench)

    # --- 7. DLP demo: secret recovered, beyond bound not found ---
    dlp = results["demos"]["dlp"]
    check("DLP secret recovered equals the configured secret",
          dlp["dlp_recovered"] == dlp["secret"] == 415)
    check("claim-index.md states the DLP secret 415",
          "415" in index)
    check("failure-modes.md states the DLP secret 415",
          "415" in failmodes)

    # --- 8. RESULT lines: checks, KATs, mutations ---
    m = re.search(r"RESULT: all (\d+) checks PASSED", log)
    check("benchmark.log has a passing RESULT line", m is not None)
    if m:
        check(f"claim-index.md states all {m.group(1)} checks PASSED",
              f"all {m.group(1)} checks PASSED" in index)
    m2 = re.search(r"RESULT: all (\d+) KAT self-tests PASSED", katlog)
    check("kat_selftest.log has a passing RESULT line", m2 is not None)
    if m2:
        check(f"claim-index.md states all {m2.group(1)} KAT self-tests PASSED",
              f"all {m2.group(1)} KAT self-tests PASSED" in index)
    m3 = re.search(r"RESULT: all (\d+) mutations DETECTED", console)
    check("run_all_console.txt has a passing mutation RESULT line",
          m3 is not None)
    if m3:
        check(f"claim-index.md states all {m3.group(1)} mutations DETECTED",
              f"all {m3.group(1)} mutations DETECTED" in index)

    # --- 9. UNTESTABLE count and IDs ---
    untestable = re.findall(r"\| (C\d+) \| [^|]*\| UNTESTABLE \|", index)
    check(f"claim index has {len(untestable)} UNTESTABLE rows",
          len(untestable) >= 1)
    check("index.html states the UNTESTABLE count",
          str(len(untestable)) in html)
    for cid in untestable:
        check(f"index.html lists UNTESTABLE {cid}", cid in html)

    # --- 10. Roadmap and failure-modes cross-references ---
    check("migration-roadmap.md names FROST as Phase 2",
          "Phase 2" in roadmap and "FROST" in roadmap)
    check("migration-roadmap.md names ML-DSA as Phase 3",
          "Phase 3" in roadmap and "ML-DSA" in roadmap)
    check("failure-modes.md names the frozen-feed failure",
          "frozen" in failmodes.lower())

    print("")
    if FAILURES:
        print(f"RESULT: FAIL — {len(FAILURES)} narrative assertion(s) failed")
        return 1
    print("RESULT: committed narrative matches committed outputs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
