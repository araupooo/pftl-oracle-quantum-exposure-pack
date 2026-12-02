# PFTL Oracle Quantum-Exposure Migration Evidence Pack

Audit of the quantum exposure of oracle price-feed designs
relevant to PFTL (Chainlink OCR, Pyth, API3, XRPL Price Oracle,
Chronicle Scribe, RedStone). Confirmed signing algorithms for
Chainlink, Pyth, XRPL Price Oracle, and Chronicle are
elliptic-curve based. API3 and RedStone signing algorithms were
not established from the documentation reviewed.
ML-DSA and SLH-DSA with threshold-signature and delay defences,
and a migration roadmap with runnable benchmarks.

## Contents

- `research/research-report.md` — research-first report.
  Sources and limitations are documented in CITATIONS.md;
  several incident accounts rely on secondary reporting.
- `model/` — the runnable pack:
  - `parameters.py` — published parameter tables with sources.
  - `oracle_models.py` — report-size formulas and the
    hardness-assumption registry.
  - `oracle_demo.py` — toy models: toy Schnorr signatures over a
    small safe-prime group, feed aggregation with median and
    quorum, timelock, toy discrete-log recovery.
  - `run.py` — benchmark runner (writes `outputs/`, runs 567
    fail-closed checks).
  - `selftest.py` — 71 deterministic KAT-style self-tests.
- `outputs/` — unedited logs and results: `results.json`
  (deterministic), `sizes_table.txt` (deterministic),
  `timings.json` (wall clock, snapshot-hashed),
  `benchmark.log`, `kat_selftest.log`, `provenance.json`.
- `reports/` — `benchmarks.md`, `claim-index.md` (34 claims with
  exact output pointers), `migration-roadmap.md`,
  `failure-modes.md`.
- `scripts/` — `run_all.sh`, `clean_reproduce.sh`,
  `verify_digests.sh`, `make_manifests.sh`, `mutation_tests.py`,
  `check_claims.py`, `check_narrative.py`.
- `CITATIONS.md` — every source for every claim.
- `SHA256SUMS`, `outputs/SHA256SUMS`,
  `outputs/SNAPSHOT-SHA256SUMS`, `MANIFESTS.md` — digests.

## Reproduce

```sh
bash scripts/run_all.sh        # self-tests, benchmarks, manifests, mutation tests
bash scripts/clean_reproduce.sh # fresh-copy byte-identical reproduction proof
sh scripts/verify_digests.sh   # verify all three manifests
python3 scripts/check_claims.py
python3 scripts/check_narrative.py
```

Standard library only; no network at run time. Python 3.12.3.

## Headline findings

1. Confirmed signing algorithms for Chainlink, Pyth, XRPL Price
   Oracle, and Chronicle are elliptic-curve based and Shor-vulnerable:
   Chainlink OCR (Ed25519 off-chain, ECDSA secp256k1 on-chain), Pyth
   Pro (ECDSA secp256k1, 3-of-5 routers), XRPL Price Oracle
   (OracleSet signed with the Owner's secp256k1 or Ed25519 key).
   API3 and RedStone signing algorithms were not established from
   the documentation reviewed. No post-quantum scheme was found in
   any verified primary oracle document.
2. ML-DSA-87 signatures are 4,627 bytes vs 64–65 bytes classical
   (~72x); SLH-DSA-256f is 49,856 bytes (~779x). At the DON-31
   quorum (11), a per-signer ML-DSA-87 report is 50,993 bytes
   (815,888 gas of calldata) vs 811 bytes (12,976 gas) for ECDSA.
3. Threshold schemes collapse the report: FROST is one 64-byte
   signature however many signers (160-byte report at any quorum),
   and threshold ML-DSA-87 is one 4,627-byte signature (4,723-byte
   report, 75,568 gas) — but threshold ML-DSA is research stage
   with no NIST standard.
4. The failures that actually drained funds were not signature
   breaks: Synthetix averaged a 1,000x outlier (mean aggregation),
   Mango/Venus/bZx trusted thin-venue prices, Compound trusted
   one venue, LUNA's feed froze at its circuit breaker. A
   signature migration fixes none of those by itself — median
   aggregation, freshness gates, and delay defences have to go
   with it.
5. The median absorbs a 10x outlier in the toy feed (97,373.25
   vs a true 97,412.50); a forged observation is dropped while
   the quorum still accepts the feed; below-quorum and stale
   feeds are rejected; a timelocked update applied early is
   rejected.
6. Migration order: inventory long-lived stored feeds first,
   dual-sign + freshness gates, FROST threshold signing, ML-DSA
   for oracle signing (per-signer by default, threshold as the
   upgrade path), timelock + dispute window, retire classical
   schemes by feed lifetime — inside the NIST IR 8547 schedule
   (deprecate after 2030, disallow after 2035).

## Labels

- MEASURED: produced by this pack's toy-model harness.
- COMPUTED-FROM-PUBLISHED: arithmetic on published anchors.
- SECONDARY: figure from a named standard/paper/documentation
  page, not re-measured here.
- UNTESTABLE: could not be tested here (2 claims, C32–C33).
