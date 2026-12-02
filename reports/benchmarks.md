# Benchmarks

Methodology, published signature-size tables, report sizes, and
measured toy-model results. Read the labels: every timing in this
document is a **toy-model local timing, NOT production performance**.
No production oracle was run in this environment; the only code
executed locally is the standard-library toy models in
`model/oracle_demo.py` (toy Schnorr signatures over a small
safe-prime group, feed aggregation with median and quorum, a
timelock, and a toy discrete-log recovery). What the pack can
honestly compare is the *structure* — signature sizes from
published parameters, report-size formulas, scaling laws, tamper
behaviour, and the assumption registry — not production oracle
speed or production signature verification cost.

## 1. Methodology

- Harness: `model/run.py` (entry point), `model/parameters.py`
  (published tables with sources), `model/oracle_models.py`
  (report-size formulas and the assumption registry),
  `model/oracle_demo.py` (toy models). Standard library only;
  nothing is installed at reproduce time.
- Machine: this VM. Python: CPython 3.12.3. The live-collected
  environment of any run is recorded in `outputs/provenance.json`,
  never in `outputs/results.json` — a fresh runner must not be
  misidentified as this machine.
- Repetitions: fixed counts per operation, never derived from a
  wall-clock probe (a timing-derived count would make the timing
  structure itself non-reproducible). Toy Schnorr sign/verify 200
  reps; feed aggregation 5 reps; toy discrete-log brute force 3
  reps. Every reported figure states its reps. Median and the full
  sample list are recorded in `outputs/timings.json`.
- Deterministic outputs (`outputs/results.json`,
  `outputs/sizes_table.txt`, `outputs/kat_selftest.log`) reproduce
  byte-for-byte; wall-clock artifacts (`outputs/timings.json`,
  `outputs/benchmark.log`, `outputs/provenance.json`) are recorded
  unedited and integrity-pinned by the snapshot manifest.
- Two different quorums appear in this pack and must not be
  confused: the feed demo uses a strong quorum of 5 of 7 nodes
  (2f+1 for f=2), meaning five distinct authorized signers —
  repeated observations from one key count once toward quorum —
  while the report-size model uses the OCR attestation quorum of
  f+1 (3 of 7, 7 of 19, 11 of 31) — the documented Chainlink rule
  ("When a report is signed by f + 1 oracles, it is called
  attested"). Pyth's 3-of-5 and Wormhole's 13-of-19 are the
  documented fixed quorums.

## 2. Signature sizes from published parameters (SECONDARY)

Signature sizes for all 17 schemes in the registry. ML-DSA from
FIPS 204 Table 2; SLH-DSA from FIPS 205 Table 2; Ed25519 from RFC
8032; ECDSA from FIPS 186-5 / Wormhole VAA; FROST from RFC 9591;
threshold ECDSA and threshold ML-DSA from the papers named in
`CITATIONS.md`. SLH-DSA private keys are derived from FIPS 205
section 3 (sk = 4n), not tabulated.

| scheme | pk | sk | sig | kind |
|---|---|---|---|---|
| ECDSA-secp256k1 | 33 | 32 | 65 | per-signer |
| ECDSA-P-256 | 33 | 32 | 64 | per-signer |
| Ed25519 | 32 | 32 | 64 | per-signer |
| Schnorr-secp256k1 | 32 | 32 | 64 | per-signer |
| FROST-Ed25519 | 32 | 32 | 64 | threshold |
| Threshold-ECDSA-secp256k1 | 33 | 32 | 64 | threshold |
| Schnorr-aggregated | 32 | 32 | 64 | threshold |
| Threshold-ML-DSA-87 | 2,592 | 4,896 | 4,627 | threshold |
| ML-DSA-44 | 1,312 | 2,560 | 2,420 | per-signer |
| ML-DSA-65 | 1,952 | 4,032 | 3,309 | per-signer |
| ML-DSA-87 | 2,592 | 4,896 | 4,627 | per-signer |
| SLH-DSA-128s | 32 | 64 | 7,856 | per-signer |
| SLH-DSA-128f | 32 | 64 | 17,088 | per-signer |
| SLH-DSA-192s | 48 | 96 | 16,224 | per-signer |
| SLH-DSA-192f | 48 | 96 | 35,664 | per-signer |
| SLH-DSA-256s | 64 | 128 | 29,792 | per-signer |
| SLH-DSA-256f | 64 | 128 | 49,856 | per-signer |

The classical signatures are 64–65 bytes. The post-quantum
signatures are 2,420–49,856 bytes: ML-DSA-44 (2,420 B) is ~38x an
Ed25519 signature (64 B); SLH-DSA-128s (7,856 B) is ~123x;
SLH-DSA-256f (49,856 B) is ~779x. Threshold schemes do not change
the per-signature size — FROST is 64 bytes, exactly a single-party
Ed25519 signature — but they change how many signatures a report
carries (section 3).

## 3. Report sizes (COMPUTED-FROM-PUBLISHED)

One feed update = a 96-byte header (model assumption: 32-byte
price + 8-byte timestamp + 32-byte round/config id + 24-byte feed
identifier) + one signature per signer in the quorum (per-signer
schemes) or one signature total (threshold / aggregated schemes).
Signer public keys are assumed registered in the on-chain
configuration (as in Chainlink OCR configs and Pyth router sets)
and are NOT in the per-report bytes; the with-keys column adds
them. The with-keys variant adds quorum x pk_bytes for per-signer
schemes, or one pk_bytes for threshold/aggregated schemes.

Report size at the DON-31 quorum (11 of 31 nodes, OCR attestation
f+1 for f=10):

| scheme | report bytes | with keys | kind |
|---|---|---|---|
| ECDSA-secp256k1 | 811 | 1,174 | per-signer |
| ECDSA-P-256 | 800 | 1,163 | per-signer |
| Ed25519 | 800 | 1,152 | per-signer |
| Schnorr-secp256k1 | 800 | 1,152 | per-signer |
| FROST-Ed25519 | 160 | 192 | threshold |
| Threshold-ECDSA-secp256k1 | 160 | 193 | threshold |
| Schnorr-aggregated | 160 | 192 | threshold |
| Threshold-ML-DSA-87 | 4,723 | 7,315 | threshold |
| ML-DSA-44 | 26,716 | 41,148 | per-signer |
| ML-DSA-65 | 36,495 | 57,967 | per-signer |
| ML-DSA-87 | 50,993 | 79,505 | per-signer |
| SLH-DSA-128s | 86,512 | 86,864 | per-signer |
| SLH-DSA-128f | 188,064 | 188,416 | per-signer |
| SLH-DSA-192s | 178,560 | 179,088 | per-signer |
| SLH-DSA-192f | 392,400 | 392,928 | per-signer |
| SLH-DSA-256s | 327,808 | 328,512 | per-signer |
| SLH-DSA-256f | 548,512 | 549,216 | per-signer |

The full table — all six model networks (DON-7 quorum 3, DON-19
quorum 7, DON-31 quorum 11, Pyth-5 quorum 3, Wormhole-19 quorum
13, XRPL-single quorum 1) — is `outputs/sizes_table.txt`. Two
readings matter. First, per-signer post-quantum reports at quorum
11 run 26,716–548,512 bytes across all nine per-signer ML-DSA and
SLH-DSA parameter sets (ML-DSA-44 26,716; ML-DSA-65 36,495;
ML-DSA-87 50,993; SLH-DSA-128s 86,512; SLH-DSA-128f 188,064;
SLH-DSA-192s 178,560; SLH-DSA-192f 392,400; SLH-DSA-256s 327,808;
SLH-DSA-256f 548,512), against 800–811 bytes for the classical
per-signer schemes. Second, threshold schemes collapse the report:
FROST, threshold ECDSA, and aggregated Schnorr are 160 bytes at
any quorum, and threshold ML-DSA-87 is 4,723 bytes — one ML-DSA-87
signature instead of eleven.

## 4. Scaling: report size growth from quorum 3 to quorum 11

Growth factors from quorum 3 to quorum 11, each with its own
basis — they are not all the same kind of number, and the table in
`outputs/sizes_table.txt` records the basis per kind:

- Signature payload alone grows 3.67× (11/3) for per-signer
  schemes: the payload is quorum x sig_bytes, so the ratio is
  exactly q2/q1 from the pack's own report model.
- Total report growth is smaller, because the fixed 96-byte header
  dilutes it: 2.78×–2.79× for the classical 64–65-byte signatures
  (ECDSA-secp256k1 2.79×, ECDSA-P-256 2.78×, Ed25519 2.78×,
  Schnorr-secp256k1 2.78×) and 3.63×–3.66× for the post-quantum
  per-signer schemes (ML-DSA-44 3.63×, ML-DSA-65 3.64×, ML-DSA-87
  3.65×, SLH-DSA-128s 3.66×, SLH-DSA-128f 3.66×, SLH-DSA-192s
  3.66×, SLH-DSA-192f 3.66×, SLH-DSA-256s 3.66×, SLH-DSA-256f
  3.66×). Each figure is the ratio of the pack's own computed
  report sizes at the two quorums.
- Threshold / aggregated schemes stay constant at 1×: one
  signature however many signers, so the report is 160 bytes
  (FROST, threshold ECDSA, aggregated Schnorr) or 4,723 bytes
  (threshold ML-DSA-87) at every quorum.

The practical reading: growing the oracle set is cheap for
threshold schemes (no size growth at all) and roughly linear for
per-signer schemes — but the per-signer post-quantum reports start
from 7,356–149,664 bytes already at quorum 3, so the growth
multiplies an already-large base.

## 5. Toy-model timings (MEASURED, this machine only)

| operation | median | reps |
|---|---|---|
| schnorr_verify | < 0.02 ms | 200 |
| schnorr_sign | < 0.02 ms | 200 |
| dlp_bruteforce_1013 | 0.03156 ms | 3 |
| feed_aggregate_7 | 0.1080 ms | 5 |
| feed_aggregate_31 | 0.4284 ms | 5 |

The fastest operation is schnorr_verify (a single toy Schnorr
verification over the small safe-prime group). The slowest operation is feed_aggregate_31 (signing and verifying 31 feed observations and taking the median). In the committed run, schnorr_verify is fastest and feed_aggregate_31 is slowest, with a median ratio of approximately 165× (the slowest toy operation is ~165× the fastest). None of these numbers is a
production oracle time: the signatures are pure-Python operations
over a 1,013-order group, and the feed aggregation is a toy median
over 7–31 observations — the demonstration is the verification and
quorum logic, not how fast it runs.

## 6. Tamper behaviour (MEASURED)

All tamper tests fail verification, as they must: a tampered price
message, a signature from the wrong key, and a tampered signature
component all fail toy Schnorr verification. What the aggregator
enforces, precisely, is this: it reconstructs the signed message
from the price and timestamp fields it consumes and verifies the
signature against that reconstruction, so changing only the price
field or only the timestamp field after signing is rejected just
as changing the message itself is. A forged observation is
dropped from the feed (1 bad signature) while the remaining
quorum of distinct authorized signers still accepts the feed;
five copies of one valid observation from a single key do not
reach a quorum of five distinct signers and are rejected.
Below-quorum and stale feeds are rejected outright. The full
outcome table is `outputs/results.json` `demos.schnorr`,
`demos.feed`, `demos.timelock`, `demos.dlp`. In short: all tamper
tests fail.

## 7. Migration cost sketch (COMPUTED-FROM-PUBLISHED)

Calldata only, at a flat 16 gas per non-zero calldata byte
(EIP-2028), for a DON-31 report (quorum 11). This is a
transparent, worst-case sketch, not a measured gas figure: it
assumes every calldata byte is non-zero, so 16 gas/byte is the
maximum per byte (zero bytes cost 4 gas). Signature verification
itself (ecrecover, Ed25519 precompile, ML-DSA verification) is NOT
covered by this sketch and is stated as unmodelled.

- ECDSA-secp256k1: 811 bytes → 12,976 gas of calldata.
- ECDSA-P-256 / Ed25519 / Schnorr-secp256k1: 800 bytes → 12,800 gas.
- FROST-Ed25519 / Threshold-ECDSA-secp256k1 / Schnorr-aggregated:
  160 bytes → 2,560 gas.
- Threshold-ML-DSA-87: 4,723 bytes → 75,568 gas.
- ML-DSA-44: 26,716 bytes → 427,456 gas.
- ML-DSA-65: 36,495 bytes → 583,920 gas.
- ML-DSA-87: 50,993 bytes → 815,888 gas.
- SLH-DSA-128s: 86,512 bytes → 1,384,192 gas.
- SLH-DSA-128f: 188,064 bytes → 3,009,024 gas.
- SLH-DSA-192s: 178,560 bytes → 2,856,960 gas.
- SLH-DSA-192f: 392,400 bytes → 6,278,400 gas.
- SLH-DSA-256s: 327,808 bytes → 5,244,928 gas.
- SLH-DSA-256f: 548,512 bytes → 8,776,192 gas.

Daily calldata at the hourly-update scenario (24 updates/day):
ECDSA-secp256k1 311,424 gas/day; FROST 61,440 gas/day;
threshold ML-DSA-87 1,813,632 gas/day; ML-DSA-87 19,581,312
gas/day; SLH-DSA-256f 210,628,608 gas/day. At the per-minute
scenario (1,440 updates/day) the same figures are 60x larger:
ECDSA-secp256k1 18,685,440 gas/day; SLH-DSA-256f 12,637,716,480
gas/day. These are model scenarios, not measured feed cadences.

The calldata cost of a per-signer post-quantum report is one to
three orders of magnitude above the classical report. That is the
central migration tension: the cheapest report on-chain is the one
Shor breaks. Among the modeled schemes, threshold ML-DSA-87 gives
the smallest post-quantum report at quorum 11: 4,723 bytes versus
26,716-548,512 bytes for per-signer PQ reports. It remains
approximately 5.8-5.9x the classical per-signer report size. All
figures in this section are calldata bytes only, not total
on-chain cost: signature verification cost is unmodelled here.

## 8. Staleness exposure (COMPUTED-FROM-PUBLISHED)

A forged or stale price can sit on chain until the next update
replaces it; the window is bounded by the heartbeat interval
(model parameter). At a 60-second heartbeat the worst-case stale
window is 60 seconds; at a 3,600-second heartbeat it is 3,600
seconds. The window is the heartbeat by construction of the
model — the point is that heartbeat choice, not cryptography, sets
how long a bad price lives on chain.
