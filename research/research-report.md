# Research Report: Quantum Exposure of Oracle Price-Feed Designs

Research date: 2026-12-02 (UTC) / 3 Dec 2026 (WIB). All facts below
were verified against the primary source named in each row on that
date, by opening the source live or by corroborating search
results from it. Figures marked SECONDARY are taken from a
standard, paper, or vendor documentation page, not measured in
this pack. Gaps — things the sources do NOT say — are recorded
explicitly in section 7; they are findings, not omissions.

## 1. How live oracle designs sign and aggregate

### 1.1 Chainlink OCR (Data Feeds)

- Two different keys: observations are signed off-chain with
  Ed25519 (EdDSA); reports are signed on-chain with ECDSA
  secp256k1 on Ethereum and Ed25519 on Solana. Source: libocr
  Go package docs
  (https://pkg.go.dev/github.com/GoPlugin/libocr/offchainreporting/types):
  "SignOnChain returns an ethereum-style ECDSA secp256k1 signature
  on msg." / "SignOffChain returns an EdDSA-Ed25519 signature on
  msg." / "There are three key pairs to track, here: - The
  on-chain signing key pair (secp256k1), used to sign contract
  reports - The off-chain key signing key pair (Ed25519), used to
  sign observations".
- Aggregation: the leader aggregates freshly signed observations
  into a report; when a quorum of followers approves it, the
  leader assembles a final report with the quorum's signatures;
  the on-chain aggregator verifies the quorum's signatures and
  exposes the median value with a block timestamp and a round ID.
  Source: Chainlink docs
  (https://docs.chain.link/architecture-overview/off-chain-reporting?parent=dataFeeds).
- Quorum rule: n = 3f+1 with at most f Byzantine oracles; a report
  signed by f+1 oracles is "attested". Source: OCR3 paper
  (http://pages.chain.link/hubfs/PDF%20Files/OCR3%20for%20publication.pdf,
  18 Feb 2025): "Any f < n/3 oracles may exhibit Byzantine
  faults… It is expected that the protocol operates with n = 3f +
  1, since this gives optimal resilience." / "When a report is
  signed by f + 1 oracles, it is called attested."
- Freshness: new rounds start on a deviation threshold or a
  heartbeat threshold. Source: Chainlink docs
  (https://docs.chain.link/architecture-overview/architecture-decentralized-model?parent=dataFeeds).
  Per-feed numbers (e.g. ETH/USD 0.5% / 1 hour) are NOT in the
  docs text and are not cited in this pack.
- No timelock for Data Feed config changes was found in the
  Chainlink docs checked. (A Role-Based Access Control Timelock
  exists for CCIP, a different product — not cited as a Data Feeds
  mechanism.)

### 1.2 Pyth Network (current, since 26 Aug 2026)

- Pythnet (the application-specific aggregation chain) has shut
  down. Five independently operated Pyth Pro routers each compute
  and sign price aggregates; contracts accept an update when at
  least 3 of the 5 router signatures verify. The routers "use the
  same ECDSA signature scheme as the Wormhole guardians"
  (ECDSA secp256k1). Each tick the routers compress aggregates
  into a Merkle tree (Pythnet leaf format) and sign the Merkle
  root. Source: Pyth docs
  (https://docs.pyth.network/price-feeds/core/how-pyth-works/price-aggregation).
- Before 26 Aug 2026: Wormhole guardians, 13-of-19, ECDSA
  secp256k1, 65-byte signatures. Source: Wormhole docs
  (https://wormhole.com/docs/protocol/infrastructure/vaas/):
  "`signature` `[65]byte`: The ECDSA signature." / "Once a
  two-thirds majority (13 out of 19) have signed, the signatures
  are combined with the message and metadata to produce a VAA."
- Aggregation: median prices, confidence intervals from the
  interquartile range, stale publisher data removed. Source: same
  Pyth docs page.
- Staleness: `verifyUpdate` checks the signature and fee but does
  NOT check the update's age; integrators must enforce a
  freshness threshold (`getPriceNoOlderThan` vs `getPriceUnsafe`).
  Source: Pyth docs (https://docs.pyth.network/pro/best-practices).

### 1.3 API3 (dAPIs / Airnode, first-party oracles)

- Feeds are first-party oracles relying on "cryptographic
  signatures verified on-chain". Data providers sign API responses
  with the Airnode wallet; anyone can call
  `updateBeaconWithSignedData` on Api3ServerV1 with valid signed
  data. Beacon sets aggregate constituent beacons. Updates trigger
  on a deviation threshold or a heartbeat interval. Source: API3
  docs (https://docs.api3.org/oev/in-depth/data-feeds/).
- GAP (verified absence): the docs page does NOT name the
  signature algorithm — only "signed by the airnode wallet". ECDSA
  secp256k1 is a reasonable inference (Ethereum address +
  Solidity contract) but is NOT asserted in this pack. The
  beacon-set aggregation function (median vs mean) is also not
  stated in the docs.

### 1.4 XRPL Price Oracle (XLS-47)

- An `Oracle` ledger entry holds data for a single price oracle,
  up to 10 asset pairs, created/modified by an OracleSet
  transaction. `LastUpdateTime` must be within 300 seconds
  (5 minutes) of the ledger's close time. Pairs omitted from an
  update are removed as out of date. Source: xrpl.org Oracle
  ledger-entry and OracleSet pages
  (https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/oracle,
  https://xrpl.org/docs/references/protocol/transactions/types/oracleset).
- No per-price signature exists: the OracleSet transaction is
  signed with the Owner account's key (secp256k1 or Ed25519).
  Multi-signing on the Owner account is recommended. Source: same
  xrpl.org pages.
- Aggregation is consumer-side: `get_aggregate_price` returns
  mean, median, and trimmed mean for 1–200 listed oracles (trim
  1–25%), including only oracles whose `LastUpdateTime` is in the
  requested range. Source: xrpl.org
  (https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/get_aggregate_price).
- This is the design closest to PFTL's ledger model: an XRPL-based
  ledger's oracle exposure is the Owner account's signing key plus
  the consumer's choice of which oracles to trust — there is no
  in-protocol quorum.

### 1.5 Chronicle Scribe

- "Scribe is an extremely gas-efficient Oracle based on aggregated
  Schnorr signatures." It aggregates Schnorr signatures into a
  single "super signature", "which is then authenticated via
  ECDSA". Source: Chronicle docs
  (https://docs.chroniclelabs.org/Intro/Scribe/).
- GAP: quorum/threshold numbers, the curve used, and the
  optimistic-update challenge period were not on the primary docs
  page checked and are not cited here.

### 1.6 RedStone Pull

- Median by default (`aggregateValues`), configurable
  unique-signer threshold (`getUniqueSignersThreshold`),
  configurable timestamp validation (`isTimestampValid`). Source:
  RedStone docs (https://docs.redstone.finance/docs/dapps/redstone-pull/).
- GAP: the signing algorithm is NOT named on the docs page
  checked. The vendor page lists ECDSA, Ed25519, and BLS threshold
  signatures as supported schemes — that describes supported
  options, not the default, and is not asserted as the default
  here.

## 2. Post-quantum signature sizes (FIPS 204 / FIPS 205)

### 2.1 ML-DSA (FIPS 204, published 13 Aug 2024)

Table 2, "Sizes (in bytes) of keys and signatures of ML-DSA",
verified live in the FIPS document
(https://doi.org/10.6028/NIST.FIPS.204) on 2 Dec 2026:

| Parameter set | Private key | Public key | Signature | Category |
|---|---|---|---|---|
| ML-DSA-44 | 2,560 | 1,312 | 2,420 | 2 |
| ML-DSA-65 | 4,032 | 1,952 | 3,309 | 3 |
| ML-DSA-87 | 4,896 | 2,592 | 4,627 | 5 |

The expanded private key can be regenerated from a 32-byte seed.
Categories from FIPS 204 Table 1 (corroborated by RFC 9964, which
repeats Table 2 verbatim).

### 2.2 SLH-DSA (FIPS 205, published 13 Aug 2024)

Table 2, "SLH-DSA parameter sets", verified live in the FIPS
document (https://doi.org/10.6028/NIST.FIPS.205) on 2 Dec 2026.
SHA2 and SHAKE variants have identical sizes:

| Parameter set | n | Category | Public key | Signature |
|---|---|---|---|---|
| SLH-DSA-128s | 16 | 1 | 32 | 7,856 |
| SLH-DSA-128f | 16 | 1 | 32 | 17,088 |
| SLH-DSA-192s | 24 | 3 | 48 | 16,224 |
| SLH-DSA-192f | 24 | 3 | 48 | 35,664 |
| SLH-DSA-256s | 32 | 5 | 64 | 29,792 |
| SLH-DSA-256f | 32 | 5 | 64 | 49,856 |

Private-key sizes are DERIVED, not tabulated: FIPS 205 section 3
states the private key is 4n bytes, giving 64 / 96 / 128 bytes
for n = 16 / 24 / 32. The derivation is flagged in the model and
in every claim that uses it.

### 2.3 Classical comparators

- Ed25519 (RFC 8032, https://www.rfc-editor.org/rfc/rfc8032.txt):
  public and private keys 32 octets, signatures 64 octets
  (section 7).
- ECDSA P-256: raw signature (r||s) 64 bytes, raw public key 33
  bytes compressed (W3C ECDSA cryptosuite specification, citing
  FIPS 186-5). DER encoding is variable, ~70–72 bytes, and is not
  modelled.
- ECDSA secp256k1: raw (r||s) 64 bytes; the Ethereum / Wormhole
  form adds the 1-byte recovery id v, giving 65 bytes (Wormhole
  VAA: "`signature` `[65]byte`: The ECDSA signature.").

Scale (arithmetic from the verified tables): an ML-DSA-44
signature (2,420 B) is ~38x an Ed25519/ECDSA-P-256 signature
(64 B); SLH-DSA-128s (7,856 B) is ~123x; SLH-DSA-256f (49,856 B)
is ~779x.

## 3. Threshold signatures

### 3.1 FROST (RFC 9591, June 2024)

- "This document specifies the Flexible Round-Optimized Schnorr
  Threshold (FROST) signing protocol. FROST signatures can be
  issued after a threshold number of entities cooperate to compute
  a signature, allowing for improved distribution of trust and
  redundancy with respect to a secret key." Source:
  https://www.rfc-editor.org/info/rfc9591.
- Ciphersuites include FROST(Ed25519, SHA-512),
  FROST(ristretto255, SHA-512), FROST(P-256, SHA-256),
  FROST(secp256k1, SHA-256). A FROST signature is (R, z), 32+32 =
  64 bytes for these ciphersuites — identical to a single-party
  Schnorr/Ed25519 signature, and FROST(Ed25519) signatures "can be
  verified with a verifier that is compliant with [RFC8032]".
  The 64-byte total is Ne+Ns arithmetic from the RFC's own
  ciphersuite parameters, not a single sentence in the RFC.
- Consequence for oracles: a threshold-signed report is one 64-byte
  signature however many signers cooperate — the report size stops
  growing with the quorum.

### 3.2 Threshold ECDSA (GG18 / CGGMP21)

- The standard lineage: GG18 (Gennaro & Goldfeder) and CGGMP21
  (Canetti, Gennaro, Goldfeder, Makriyannis, Peled, ACM CCS 2020).
  Output is a standard ECDSA (r, s) pair: "CGGMP21 produces
  standard ECDSA signatures on secp256k1. The output is
  indistinguishable from a single-signer ECDSA signature. EVM
  ecrecover returns the expected address." Source:
  https://dfns.co/article/cggmp21-in-rust-at-last and the CGGMP21
  full paper, IACR ePrint 2021/060
  (https://eprint.iacr.org/2021/060, verified live 2 Dec 2026).
  No ePrint number for GG18 was verified in this pass and none
  is cited.

### 3.3 Threshold ML-DSA (research stage, no NIST standard)

- Mithril ("Efficient Threshold ML-DSA", Celi, del Pino, Espitau,
  Niot, Prest; ePrint 2026/013): "the first threshold signature
  scheme that is fully compatible with ML-DSA… with an average
  communication per party upper bounded by 1 MB up to 6 parties."
  Source: https://eprint.iacr.org/2026/013.pdf.
- Quorus (Bienstock, de Castro, Escudero, Polychroniadou,
  Takahashi; ePrint 2025/1163): "the first efficient and scalable
  solution for multiparty generation of [ML-DSA]… Our signatures
  verify under the same ML-DSA implementation for all security
  levels, with signature and verification key sizes matching
  ML-DSA." Source: https://eprint.iacr.org/2025/1163.pdf.
- Key point for all three (including THED, reported in IACR News
  without a verified ePrint URL): threshold ML-DSA signatures
  verify as ordinary ML-DSA signatures, so on-chain size is
  unchanged (2,420 / 3,309 / 4,627 bytes). The threshold cost is
  paid in interactive communication, not in signature size.

## 4. Timelock / delay defences (documented mechanisms)

- Chainlink: deviation threshold + heartbeat (push model). "The
  deviation threshold indicates when the feed will update…"
  "Heartbeat is a countdown timer that updates the price on-chain
  when it reaches 00:00… a backup in the event that the deviation
  threshold does not trigger an update." Source:
  https://chain.link/blog/analyze-decentralized-oracles-in-real-time.
  A delay between observations, not a timelock on usability.
- Pyth: consumer-side staleness gates. `verifyUpdate` "checks the
  signature and fee but does not check the update's age.
  Integrators must enforce a freshness threshold." Source:
  https://docs.pyth.network/pro/best-practices.
- TWAP / median aggregation as manipulation resistance: Uniswap v2
  whitepaper (https://uniswap.org/whitepaper.pdf) — "a hardened
  price oracle that accumulates the relative price of the two
  assets at the beginning of each block… to estimate the
  time-weighted average price… over arbitrary intervals."
  Manipulating a 30-minute TWAP requires holding the distorted
  price for 30 minutes against arbitrageurs. TWAP raises the cost;
  it does not eliminate manipulation, and is unsafe on
  low-liquidity pools.
- UMA Optimistic Oracle: bonded proposal + liveness (dispute
  window) + DVM vote. Default liveness 2 hours (7,200 s,
  configurable per request, commonly 2 hours–2 days); proposer
  posts a bond; undisputed after liveness, the answer is accepted;
  disputed, a matching bond escalates to the Data Verification
  Mechanism (staked UMA holders vote, ~48h, >65% of staked UMA).
  Sources: UMA contracts docs
  (https://contracts.docs.umaproject.org/contracts/financial-templates/optimistic-rewarder/OptimisticRewarder)
  plus agreeing secondary sources. The UMA official docs were not
  opened directly in this pass; the parameters rest on the
  contracts docs plus secondary agreement and are labelled
  SECONDARY.
- "Timelocked price updates" as a named, documented oracle
  mechanism was NOT found in any primary Chainlink/Pyth/UMA
  documentation checked. What exists and is documented is:
  (a) heartbeat/deviation-gated push updates (a delay, not a
  timelock), (b) consumer-side staleness/freshness gates,
  (c) UMA's liveness dispute window (a timelock-like delay before
  finality), and (d) Chainlink's former minAnswer/maxAnswer
  circuit-breaker bounds. This pack models a timelock as a
  PROPOSED defence (a published price becomes usable only after a
  delay, giving a dispute window) and labels it as such — it does
  not present it as an established oracle primitive.

## 5. The quantum threat and the standards timeline

- Shor's algorithm solves factoring and discrete logarithms
  (including ECDLP) in polynomial time (Shor 1997,
  arXiv:quant-ph/9508027). Every live oracle signing scheme in
  section 1 that was verified — ECDSA secp256k1, Ed25519, Schnorr
  — is elliptic-curve and therefore Shor-vulnerable. No
  post-quantum scheme (ML-DSA, SLH-DSA) was found in any verified
  primary oracle document in this pass.
- NIST IR 8547, *Transition to Post-Quantum Cryptography
  Standards*, finalised 27 Oct 2026: "NIST will instead deprecate
  all quantum-vulnerable digital signature algorithms after 2030
  and disallow their use under NIST standards and guidelines after
  2035." Source: https://doi.org/10.6028/NIST.IR.8547 (also
  https://csrc.nist.gov/pubs/ir/8547/final). This is a
  standards-transition schedule, not a statement that a quantum
  break exists today. The final report applies the 2030
  deprecation to all approved strengths, including P-256 and
  Ed25519, which the 2024 draft had left until 2035.

## 6. Documented oracle-failure incidents

| Incident | Date | What happened | Source |
|---|---|---|---|
| Synthetix sKRW | 25 Jun 2019 | A KRW feed API reported a price 1,000x too high; with only 2 feeds live (outage), the outlier was averaged in; a bot made >$1B paper profit in under 1 hour; funds returned for a bug bounty, no net loss. | Official post-mortem: https://blog.synthetix.io/response-to-oracle-incident/ |
| bZx (Fulcrum) | 14–15 & 17–18 Feb 2020 | Flash loans moved thin Uniswap/Kyber prices (WBTC 3x, sUSD to ~$2); bZx used the spot price as its oracle/collateral valuation; ~$350k + ~$600k lost (~$954k total). | Credible secondary: https://cointelegraph.com/features/are-the-bzx-flash-loan-attacks-signaling-the-end-of-defi ; no live official bZx post-mortem URL was verified (bZx blog now defunct). |
| Compound DAI | 26 Nov 2020 | DAI spiked to ~$1.30–1.34 on Coinbase Pro (Compound's Open Price Feed source, with Uniswap as anchor); ~$89M liquidated. | https://cointelegraph.com/news/compound-liquidator-makes-4m-as-oracles-post-inflated-dai-price ; nuance: "no evidence to suggest active manipulation" — single-venue spike vs manipulation is disputed. |
| Venus XVS | 18–19 May 2021 | XVS pumped ~$76 to ~$144 on thin Binance liquidity; Venus's oracle accepted it, letting borrowers take ~2,000 BTC + ~5,700 ETH against inflated XVS; >$200M liquidated, ~$95–100M bad debt. | https://www.theblock.co/news/defi/2021-05-19-bsc-venus-protocol-liquidations-xvs-token-possible-price-manipulation-105301 ; attribution disputed: Venus founder blamed large orders + low float. |
| Mango Markets | 11 Oct 2022 | Attacker pumped thin MNGO spot ~$0.03 to ~$0.90 (oracle-reported), borrowed ~$110–116M against the phantom unrealised profit; ~$67M later returned. | https://www.coingecko.com/research/publications/insights-and-implications-of-the-mango-squeeze ; no official Mango post-mortem URL was verified. |
| Terra/LUNA oracle freeze | 12–13 May 2022 | Chainlink's LUNA/USD feed hit its configured minimum-price circuit breaker (~$0.107) and stopped updating while LUNA fell to ~$0.01; Venus/Blizz valued deposits at the frozen price; Venus shortfall ~$11.2M (some sources say ~$14.2M — figures differ, flag as uncertain). | https://proofoftalk.io/blog/price-oracles-how-they-work-and-fail/ ; Cointelegraph, 13 May 2022. |

The pattern across incidents: the failure is rarely the signature
scheme. It is the price source (thin venue, single API), the
aggregation function (mean admits an outlier; Synthetix), the
absence of a freshness check, or a circuit breaker freezing the
feed at the worst moment (LUNA). A post-quantum signature
migration fixes none of those by itself — it fixes only the
signing-key exposure. That is why the roadmap pairs the signature
migration with aggregation, freshness, and delay defences.

## 7. Gaps and non-verifications (explicit)

1. API3's signing algorithm is not named in its docs; RedStone's
   default signing algorithm is not named on the docs page
   checked; Chronicle Scribe's quorum numbers, curve, and
   challenge period were not on the primary docs page checked.
2. Chainlink per-feed deviation/heartbeat numbers and any Data
   Feeds timelock were not verified from primary docs.
3. SLH-DSA private-key sizes are derived from FIPS 205 section 3
   (sk = 4n), not quoted from Table 2.
4. The GG18 ePrint number and the THED ePrint URL were not
   verified — not cited. The CGGMP21 full paper is cited as IACR
   ePrint 2021/060 (verified live 2 Dec 2026).
5. UMA official docs (docs.umaproject.org) were not opened
   directly; liveness/bond/vote parameters rest on UMA contracts
   docs plus agreeing secondary sources.
6. No official post-mortem URL was verified for bZx or Mango
   Markets; Compound/Venus/Terra entries rest on reputable
   reporting, with manipulation-vs-spike attribution flagged where
   disputed; the LUNA/Venus shortfall figure differs between
   sources (~$11.2M vs ~$14.2M).
7. "Timelocked price updates" as a named standard mechanism was
   not found in primary Chainlink/Pyth/UMA docs — the pack models
   a timelock as a proposed defence, not an established primitive.
8. XRPL PriceOracle mainnet enablement date was not verified from
   xrpl.org in this pass.
9. No oracle's post-quantum migration plan or date was verified
   from a primary document in this pass.
