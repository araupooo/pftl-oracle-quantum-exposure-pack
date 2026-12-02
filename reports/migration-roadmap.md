# Post-Quantum Oracle Signing Migration Roadmap

A staged plan for moving oracle price-feed signing from
Shor-vulnerable elliptic-curve schemes (ECDSA secp256k1, Ed25519,
Schnorr) to ML-DSA and SLH-DSA, with threshold-signature and
delay defences. Figures are the published values from
`reports/benchmarks.md` sections 2–3; nothing here is a production
measurement from this pack. The signature migration is only one
half of the work: the incident record shows the failures that
actually drained funds were bad price sources, mean aggregation,
missing freshness checks, and frozen feeds — so every phase below
pairs the signing change with the aggregation and freshness change
that has to go with it.

## 1. Where the exposure sits

| design | live signing (verified) | Shor-vulnerable | quorum | aggregation |
|---|---|---|---|---|
| Chainlink OCR | Ed25519 off-chain; ECDSA secp256k1 on-chain (Ethereum) | yes | f+1 attested, n=3f+1 | median |
| Pyth Pro | ECDSA secp256k1, 3-of-5 routers | yes | 3 of 5 | median + confidence interval |
| API3 dAPI | signed by airnode wallet (algorithm not named in docs) | unverified | beacon set, no number stated | beacon-set (function not stated) |
| XRPL Price Oracle | OracleSet tx signed with Owner key (secp256k1 or Ed25519) | yes | none in-protocol | consumer-side mean/median/trimmed mean |
| Chronicle Scribe | aggregated Schnorr, authenticated via ECDSA | yes | not stated on docs page | Schnorr aggregation |
| RedStone Pull | algorithm not named on docs page | unverified | configurable unique-signer threshold | median by default |

Three distinct exposures, not one: (a) key recovery — a CRQC
recovers an oracle node's private key from its public key and
signs arbitrary prices; (b) retroactive forgery — archived signed
feeds become forgeable, so any long-lived attestation (a price
used to settle a loan, a liquidation, an insurance payout)
verified years later cannot be trusted; (c) single-key control —
the XRPL Price Oracle design has one Owner per Oracle object, so
compromising that one key compromises the feed entirely, and
there is no in-protocol quorum to absorb it.

## 2. Recommended sequence

### Phase 0 — Inventory (now, no cryptography changes)

List every place an oracle signature is produced, verified, or
stored: feed signers and their keys, on-chain verifiers,
consumer contracts and their freshness checks, and any archived
signed feed a future verifier will re-check. For each, record the
scheme, the quorum rule, the aggregation function (median vs
mean — Synthetix 2019 shows a mean admits a 1,000x outlier),
the heartbeat, and whether the feed is stored. Long-lived stored
feeds are the urgent set: they are exposed to retroactive forgery
the day a CRQC exists, and migration after that day cannot repair
them. Also record which signing algorithms the docs actually name:
API3 and RedStone do not name theirs, so their migration scope is
unknown until the implementation is inspected.

### Phase 1 — Stop the bleeding: dual signing + freshness gates

Do not rip out ECDSA/Ed25519 where on-chain verification cost
dominates. Instead, dual-sign: each observation carries both the
classical signature and an ML-DSA-65 signature, and the on-chain
verifier accepts the report when the classical quorum verifies
(the post-quantum signature is recorded and checked off-chain
until verifiers exist). This buys a signed post-quantum record
for every price from day one, BUT the live trust still rests on
the classical signature: a CRQC breaks it and can forge the
report. Dual signing is a bridge, not a destination; it must be
labelled as such, with a dated plan to switch the trust anchor.
At the same time, fix the cheap defences the incident record
demands: enforce a freshness threshold on every consumer
(Pyth's `getPriceNoOlderThan`, not `getPriceUnsafe`), replace any
mean aggregation with a median, and set a heartbeat that bounds
the stale window (benchmarks section 8: 60 s vs 3,600 s).

### Phase 2 — Threshold signing (FROST) for the classical layer

Move the signer set to FROST threshold signing (RFC 9591) before
touching post-quantum sizes. A FROST report is one 64-byte
signature however many signers cooperate, so the report drops
from 811 bytes (ECDSA, quorum 11) to 160 bytes — and no single
node key can sign alone, which removes the single-key compromise
that the XRPL single-Owner design carries. This phase is
quantum-neutral (FROST is still discrete-log) but it is the
enabler for Phase 3: it proves the threshold infrastructure and
the key-management rotation that threshold ML-DSA will reuse,
and it buys the size headroom the post-quantum signatures will
consume.

### Phase 3 — ML-DSA for oracle signing

Sign observations with ML-DSA-65 (3,309-byte signatures, category
3) under the threshold infrastructure from Phase 2, or
per-signer if threshold ML-DSA is not ready. Per-signer at quorum
11 the report is 36,495 bytes (ML-DSA-65) — budget calldata
accordingly (benchmarks section 7: 583,920 gas per report at
16 gas/byte, 14,014,080 gas/day at hourly updates). Like for
like at quorum 11: ML-DSA-87 is 50,993 bytes per-signer versus
4,723 bytes threshold. With threshold ML-DSA (Mithril / Quorus,
research stage) the report is one 4,627-byte signature, 4,723
bytes total, 75,568 gas —
but threshold ML-DSA has no NIST standard, so a per-signer
deployment must be the default plan and threshold ML-DSA the
upgrade path, not the dependency. SLH-DSA-128s (7,856-byte
signatures) is the conservative choice for long-lived root keys
where the signature is verified rarely: hash-based, no lattice
assumption, but 86,512 bytes per report at quorum 11 — use it
for roots and rotations, not for every feed update.

### Phase 4 — Delay defences: timelock + dispute window

Ship the timelock this pack models: a published price becomes
usable only after a delay (3,600 s in the toy model), giving a
dispute window in which a bad price can be challenged before any
contract consumes it — the UMA optimistic-oracle pattern
(2-hour default liveness) applied to price feeds. This is a
PROPOSED defence, not an established oracle primitive: a named
standard "timelocked price update" mechanism was not identified
in the documentation reviewed; coverage was incomplete,
including UMA's official documentation, so the delay, the bond,
and the dispute procedure have to be specified and tested as new
mechanism, not adopted as a known quantity. Pair it with the circuit-breaker
lesson from LUNA: a min/max price bound that freezes the feed
creates its own failure — bounds must widen or expire, never
freeze a feed at a stale price while the market moves.

### Phase 5 — Retire the classical schemes

Retire ECDSA/Ed25519/Schnorr signing in order of feed lifetime:
long-lived settlement feeds first, then high-value lending feeds,
then short-lived informational feeds. Each retirement needs a
migration of stored feeds: re-sign the underlying prices under
the new scheme where the data still exists; where it does not,
the old feed's validity window must be closed explicitly with a
dated sunset, not left open. The NIST IR 8547 schedule (deprecate
after 2030, disallow after 2035) is the outer bound for this
phase, not the plan: oracle keys turn over faster than
certificates, so a ledger that waits until 2030 to start will be
migrating under pressure.

## 3. What NOT to do

- Do not "upgrade" an oracle by swapping ECDSA for ML-DSA and
  calling it done: the quorum rule, the aggregation function, the
  freshness check, and the fallback feed must be re-analysed
  under the new scheme. A post-quantum signature on a mean
  aggregation still admits a 1,000x outlier.
- Do not treat a threshold signature as a quorum: FROST moves
  trust from n keys to a threshold of key shares, but the report
  still needs a quorum of honest participants — the threshold
  parameter and the quorum are different numbers and must be set
  independently.
- Do not deploy threshold ML-DSA from the research papers
  verbatim (see Phase 3): Mithril and Quorus are prototypes with
  no NIST standard and no audited implementation in this pack.
- Do not assume a larger signature fixes a broken freshness
  check: Pyth's `verifyUpdate` does not check age, and no
  signature scheme changes that — the consumer must enforce it.
- Do not freeze a feed with a circuit breaker and walk away: the
  LUNA freeze shows a bound that stops updating is a failure
  mode, not a defence.

## 4. Open questions

- Production ML-DSA / SLH-DSA verification cost on PFTL's ledger
  was not measured in this pack (no production verifier was run
  here). It is unmodelled in the calldata sketch, which covers
  bytes only.
- Whether threshold ML-DSA (Mithril / Quorus) reaches an audited,
  standardised implementation affects the long-term choice between
  per-signer ML-DSA (ML-DSA-65: 36,495 bytes at quorum 11;
  ML-DSA-87: 50,993 bytes per-signer versus 4,723 bytes threshold
  at quorum 11) and threshold ML-DSA (4,723 bytes).
- The concrete on-chain verification cost for an ML-DSA report on
  an XRPL-style ledger is not computed here; it needs a real
  verifier implementation, not a calldata sketch.
- The API3 and RedStone signing algorithms were not named in the
  docs checked; their migration scope cannot be sized until the
  implementations are inspected.
