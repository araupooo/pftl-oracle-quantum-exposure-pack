# Failure Modes

Ways each oracle design in this pack can fail, what the pack does
and does not test, and what to watch for in a real deployment.

## 1. Forged feed (signature forgery)

A CRQC recovers an oracle node's private key from its public key
and signs an arbitrary price. The confirmed signing algorithms
for Chainlink, Pyth, XRPL Price Oracle, and Chronicle are
elliptic-curve based and Shor-vulnerable (ECDSA secp256k1,
Ed25519, Schnorr); the API3 and RedStone signing algorithms were
not established from the documentation reviewed. No parameter
increase repairs this: Shor is polynomial-time at any key size. The pack
demonstrates the assumption structure, not the break:
`model/oracle_demo.py` recovers a node's secret key by brute force
in a toy 1,013-order group (secret 415 recovered), showing the
search succeeds when the group is small — the production group
size is the only thing standing between that demo and a real
break, and Shor removes even that. The pack's toy Schnorr demo
also shows the honest case: a tampered message, a wrong-key
signature, and a tampered signature component all fail
verification — forgery fails while the assumption holds, and
succeeds the day it does not.

## 2. Quorum failure

### 2.1 Below-quorum aggregation

A feed with fewer valid signatures from distinct authorized
signers than the quorum must be rejected, or an attacker who
controls a minority of nodes can push a price. The pack tests
this directly: a feed with 4 of 7 observations against a quorum
of 5 distinct authorized signers is rejected, and five copies of
one valid observation from a single key are rejected as well —
repeated observations from one key count once toward quorum. What
the pack does NOT test: a real OCR round with Byzantine nodes,
where the leader must distinguish a slow node from a malicious
one.

### 2.2 Quorum vs threshold confusion

FROST and threshold ECDSA move trust from n keys to a threshold
of key shares, but the report still needs a quorum of honest
participants. Setting the threshold equal to the quorum, or
assuming a threshold signature implies a quorum was reached, is
a configuration error this pack does not test — the two numbers
must be set and audited independently.

### 2.3 Single-owner feeds (XRPL Price Oracle)

One Owner per Oracle object means one compromised key compromises
the feed entirely; there is no in-protocol quorum to absorb it.
The mitigation is consumer-side (aggregate across 1–200 oracles
via `get_aggregate_price`) and key-side (multi-signing on the
Owner account, as xrpl.org recommends). A consumer that trusts a
single Oracle object has no quorum at all.

## 3. Aggregation manipulation

### 3.1 Mean admits outliers (Synthetix, 2019)

A KRW feed API reported a price 1,000x too high; with only 2
feeds live, the outlier was averaged in and a bot made >$1B paper
profit in under an hour. The pack's median demo is the counter-
example: a 10x outlier price among 7 observations leaves the
median approximately 0.0403% from the true price (97,373.25 vs
97,412.50).
Any mean aggregation in a live feed is the Synthetix bug, still
running.

### 3.2 Thin-venue manipulation (bZx, Venus, Mango)

Flash loans moved thin Uniswap/Kyber prices (bZx, ~$954k lost);
a thin Binance XVS market pumped ~$76 to ~$144 (Venus, >$200M
liquidated); thin MNGO spot pumped ~$0.03 to ~$0.90 (Mango,
~$110–116M borrowed). In each case the oracle reported the
manipulated price correctly — the failure was the price source,
not the signature. Median aggregation across independent sources,
confidence-interval gating, and deviation thresholds are the
defences; no signature migration fixes a thin source.

### 3.3 Single-venue spike (Compound DAI, 2020)

DAI spiked to ~$1.30–1.34 on Coinbase Pro, Compound's Open Price
Feed source; ~$89M liquidated. Whether it was manipulation or a
single-venue spike is disputed — which is itself the lesson: a
feed that trusts one venue cannot tell the difference. Multiple
independent sources and a median are the defence.

## 4. Staleness and frozen feeds

### 4.1 Stale feed accepted (Pyth)

Pyth's `verifyUpdate` checks the signature and fee but NOT the
update's age. A consumer that calls `getPriceUnsafe` (or forgets
the freshness threshold) consumes a stale price with a valid
signature. The pack tests the gate directly: observations 120 s
old against a 60 s heartbeat are rejected (7 stale, 0 valid).
What the pack does NOT test: a real consumer contract's
freshness configuration.

### 4.2 Frozen feed (Chainlink LUNA, 2022)

Chainlink's LUNA/USD feed hit its configured minimum-price
circuit breaker (~$0.107) and stopped updating while LUNA fell
to ~$0.01; Venus/Blizz valued deposits at the frozen price
(Venus shortfall ~$11.2M, some sources ~$14.2M — uncertain). A
circuit breaker that freezes a feed is a failure mode, not a
defence: bounds must widen or expire, never hold a stale price
while the market moves.

### 4.3 Stale window

A forged or stale price lives on chain until the next update.
The pack models the window as the heartbeat interval: 60 s at a
60-second heartbeat, 3,600 s at a 3,600-second heartbeat. The
heartbeat is a security parameter, not just a liveness knob.

## 5. Timelock failure modes

### 5.1 Early application

A price applied before its delay expires defeats the dispute
window. The pack tests this directly: applying at 1,800 s into a
3,600 s delay is rejected; applying at exactly 3,600 s is
accepted; applying one second early (3,599 s) is rejected.

### 5.2 The timelock is a proposal, not a primitive

A named standard "timelocked price update" mechanism was not
identified in the documentation reviewed; coverage was
incomplete, including UMA's official documentation. The delay,
the bond, and the dispute procedure in roadmap Phase 4 are new
mechanism to be specified and tested — adopting them as if they
were a known quantity would be the same class of error as
trusting an unnamed signing algorithm. The pack's timelock demo
proves the arithmetic of the delay, not the economics of the
dispute.

## 6. Fallback-feed failure

A fallback feed is only a defence if it is independent: same
signer set, same price source, or same key-management failure
makes the fallback fail with the primary. The pack tests the
mechanics: a fresh fallback feed from a second node set with its
own signer keys and quorum is accepted while the primary is stale. What the pack
does NOT test: correlation between the primary and fallback
sources — that is an operational property, not a code property.

## 7. Threshold-signature immaturity

Threshold ML-DSA (Mithril, Quorus) is research stage: no NIST
standard, no audited implementation in this pack. Treating
research parameters or unaudited implementations as standardized
production components would introduce deployment risk. FROST (RFC
9591) IS standardised, but only for discrete-log schemes: it
fixes the size problem, not the quantum problem. The two must not
be conflated: a FROST report is 160 bytes and quantum-vulnerable;
a threshold ML-DSA report is 4,723 bytes and quantum-safe but
unstandardised.

## 8. Toy-model limits (what this pack does NOT prove)

- The toy Schnorr group (order 1,013) proves the signing and
  verification mechanics and the brute-force discrete-log
  mechanics; it proves nothing about production curve security.
  Its whole point is that the discrete log is breakable when
  parameters are small.
- The feed aggregation demo proves the median, quorum, staleness,
  forgery-drop, and fallback mechanics for a toy feed; it is not
  a Chainlink OCR round, a Pyth router, or an XRPL OracleSet.
- The timelock demo proves the delay arithmetic; it is not a
  dispute mechanism with bonds and voters.
- No production signer or verifier was executed; no signature
  verification time or gas cost for any of the 17 schemes is
  measured here. Published signature sizes are SECONDARY figures
  from the standards, cited in `CITATIONS.md`. The calldata
  sketch covers bytes only, at a flat 16 gas/byte.
- The report sizes at quorums other than the published anchors
  are MODEL outputs (the pack's 96-byte header plus quorum x
  signature size), not measurements; they are labelled as such
  everywhere they appear.
