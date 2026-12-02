# Citations

Every measured or specification-derived claim in this pack traces
to one of the sources below. All sources were read or verified live
on 2026-12-02 (UTC) / 3 Dec 2026 (WIB). Labels in
`reports/claim-index.md` say whether a figure is MEASURED locally,
COMPUTED-FROM-PUBLISHED, SECONDARY (from a source below, not
re-measured), or UNTESTABLE.

## Primary sources: standards

1. NIST FIPS 204, *Module-Lattice-Based Digital Signature
   Standard*, published 13 Aug 2024.
   https://doi.org/10.6028/NIST.FIPS.204
   — ML-DSA: Table 2 sizes (ML-DSA-44 pk 1,312 / sk 2,560 / sig
   2,420; ML-DSA-65 1,952 / 4,032 / 3,309; ML-DSA-87 2,592 /
   4,896 / 4,627); categories 2 / 3 / 5 (Table 1); 32-byte seed
   regenerates the expanded private key. Verified live 2 Dec 2026
   (Table 2 rows read in the opened document).
2. NIST FIPS 205, *Stateless Hash-Based Digital Signature
   Standard*, published 13 Aug 2024.
   https://doi.org/10.6028/NIST.FIPS.205
   — SLH-DSA: Table 2 sizes (128s pk 32 / sig 7,856; 128f 32 /
   17,088; 192s 48 / 16,224; 192f 48 / 35,664; 256s 64 / 29,792;
   256f 64 / 49,856); private key is 4n bytes (section 3), giving
   sk 64 / 96 / 128 bytes — derived, not tabulated. Verified live
   2 Dec 2026.
3. NIST FIPS 186-5, *Digital Signature Standard (DSS)*, published
   3 Feb 2023. https://doi.org/10.6028/NIST.FIPS.186-5
   — ECDSA / EdDSA standard. The P-256 byte sizes (raw signature
   64 bytes, compressed public key 33 bytes) are taken from the
   W3C ECDSA cryptosuite specification, which cites FIPS 186-5:
   https://w3c.github.io/vc-di-ecdsa/
4. RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*,
   January 2017. https://www.rfc-editor.org/rfc/rfc8032.txt
   — Ed25519: public and private keys 32 octets, signatures 64
   octets (section 7). Verified live 2 Dec 2026.
5. RFC 9591, *The Flexible Round-Optimized Schnorr Threshold
   (FROST) Protocol*, June 2024.
   https://www.rfc-editor.org/info/rfc9591
   — FROST: threshold Schnorr; signatures (R, z) are 64 bytes for
   the Ed25519 / P-256 / secp256k1 ciphersuites and FROST(Ed25519)
   signatures verify under an RFC 8032 verifier. Verified via
   search results from RFC mirrors 2 Dec 2026.
6. BIP 340, *Schnorr Signatures for secp256k1*, 2020.
   https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
   — "This document proposes a standard for 64-byte Schnorr
   signatures over the elliptic curve secp256k1"; the signature
   encoding is (R, s), 32+32 bytes. Verified live 2 Dec 2026.
7. RFC 9964, *ML-DSA for JOSE and COSE*, May 2026.
   https://www.rfc-editor.org/rfc/rfc9964
   — Repeats FIPS 204 Table 2 verbatim (ML-DSA sizes); ML-DSA-44
   category 2, ML-DSA-65 category 3, ML-DSA-87 category 5.
8. NIST IR 8547, *Transition to Post-Quantum Cryptography
   Standards*, finalised 27 Oct 2026.
   https://doi.org/10.6028/NIST.IR.8547
   (also https://csrc.nist.gov/pubs/ir/8547/final)
   — "NIST will instead deprecate all quantum-vulnerable digital
   signature algorithms after 2030 and disallow their use under
   NIST standards and guidelines after 2035." Applies to all
   approved strengths, including P-256 and Ed25519.
9. EIP-2028 — 16 gas per non-zero calldata byte (used only for the
   transparent calldata-cost sketch in `reports/benchmarks.md`
   section 6). https://eips.ethereum.org/EIPS/eip-2028
10. Peter W. Shor, "Polynomial-Time Algorithms for Prime
   Factorization and Discrete Logarithms on a Quantum Computer",
   SIAM Journal on Computing 26(5), 1997.
   https://arxiv.org/abs/quant-ph/9508027
   — Shor's algorithm breaks factoring and discrete logarithms
   (including ECDLP) in polynomial time. Verified live 2 Dec 2026.

## Primary sources: oracle documentation

11. Chainlink docs, *Off-Chain Reporting*.
    https://docs.chain.link/architecture-overview/off-chain-reporting?parent=dataFeeds
    — "The aggregator verifies that a quorum of nodes signed the
    report and exposes the median value to consumers as an answer
    with a block timestamp and a round ID."
12. Chainlink docs, *Architecture: Decentralized Model*.
    https://docs.chain.link/architecture-overview/architecture-decentralized-model?parent=dataFeeds
    — Deviation threshold and heartbeat threshold trigger new
    aggregation rounds.
13. libocr Go package docs (Chainlink OCR library).
    https://pkg.go.dev/github.com/GoPlugin/libocr/offchainreporting/types
    — "SignOnChain returns an ethereum-style ECDSA secp256k1
    signature on msg." / "SignOffChain returns an EdDSA-Ed25519
    signature on msg." / three key pairs: on-chain secp256k1,
    off-chain Ed25519, config encryption X25519.
14. Chainlink OCR3 paper (18 Feb 2025).
    http://pages.chain.link/hubfs/PDF%20Files/OCR3%20for%20publication.pdf
    — n = 3f+1, "When a report is signed by f + 1 oracles, it is
    called attested."
15. Pyth docs, *Price Aggregation*.
    https://docs.pyth.network/price-feeds/core/how-pyth-works/price-aggregation
    — Pythnet shut down; five Pyth Pro routers compute and sign
    aggregates, 3-of-5 signatures required; routers "use the same
    ECDSA signature scheme as the Wormhole guardians"; median
    prices, confidence intervals from interquartile range.
16. Pyth docs, *Best Practices*.
    https://docs.pyth.network/pro/best-practices
    — `verifyUpdate` "checks the signature and fee but does not
    check the update's age. Integrators must enforce a freshness
    threshold." / `getPriceNoOlderThan` vs `getPriceUnsafe`.
17. Wormhole docs, *VAAs*.
    https://wormhole.com/docs/protocol/infrastructure/vaas/
    — "`signature` `[65]byte`: The ECDSA signature." / 13 of 19
    guardians sign for a VAA.
18. API3 docs, *Data Feeds*.
    https://docs.api3.org/oev/in-depth/data-feeds/
    — First-party oracles, "cryptographic signatures verified
    on-chain"; Airnode signs with the airnode wallet;
    `updateBeaconWithSignedData`; beacon sets; deviation threshold
    and heartbeat interval. The signature algorithm is NOT named
    in these docs.
19. XRPL docs, *Oracle* ledger entry.
    https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/oracle
    — Up to 10 asset pairs per Oracle object; Owner has update and
    delete privileges; multi-signing recommended; Provider field
    identifies the provider (e.g. Chainlink, Band, DIA).
20. XRPL docs, *OracleSet* transaction.
    https://xrpl.org/docs/references/protocol/transactions/types/oracleset
    — `LastUpdateTime` must be within 300 seconds (5 minutes) of
    the ledger's close time; more than five PriceData objects
    require two owner reserves.
21. XRPL docs, *get_aggregate_price*.
    https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/get_aggregate_price
    — Returns mean, median, and trimmed mean for 1–200 oracles;
    trim 1–25%.
22. Chronicle docs, *Scribe*.
    https://docs.chroniclelabs.org/Intro/Scribe/
    — "Scribe is an extremely gas-efficient Oracle based on
    aggregated Schnorr signatures." / single super-signature
    "authenticated via ECDSA".
23. RedStone docs, *Pull Model*.
    https://docs.redstone.finance/docs/dapps/redstone-pull/
    — Median by default (`aggregateValues`); configurable
    unique-signer threshold; timestamp validation. The signing
    algorithm is NOT named on this docs page.
24. Uniswap v2 whitepaper. https://uniswap.org/whitepaper.pdf
    — "a hardened price oracle that accumulates the relative price
    of the two assets at the beginning of each block" for
    time-weighted average prices.

## Papers: threshold signatures

25. Celi, del Pino, Espitau, Niot, Prest, "Efficient Threshold
    ML-DSA" (Mithril), IACR ePrint 2026/013.
    https://eprint.iacr.org/2026/013.pdf
    — "the first threshold signature scheme that is fully
    compatible with ML-DSA… with an average communication per
    party upper bounded by 1 MB up to 6 parties."
26. Bienstock, de Castro, Escudero, Polychroniadou, Takahashi,
    "Quorus", IACR ePrint 2025/1163.
    https://eprint.iacr.org/2025/1163.pdf
    — "the first efficient and scalable solution for multiparty
    generation of [ML-DSA]… Our signatures verify under the same
    ML-DSA implementation for all security levels, with signature
    and verification key sizes matching ML-DSA."
27. Gennaro & Goldfeder, "Fast Multiparty Threshold ECDSA with
    Fast Trustless Setup" (GG18); Canetti, Gennaro, Goldfeder,
    Makriyannis, Peled, "UC Non-Interactive, Proactive, Threshold
    ECDSA with Identifiable Aborts", ACM CCS 2020 (CGGMP21).
    Full paper: https://eprint.iacr.org/2021/060 (verified live
    2 Dec 2026; the ePrint page is the full version of the CCS'20
    extended abstract). Description:
    https://dfns.co/article/cggmp21-in-rust-at-last
    — Threshold ECDSA produces standard (r, s) signatures. No
    ePrint number for GG18 was verified in this pass.

## Secondary sources: incidents and mechanisms

28. Synthetix, "Response to Oracle Incident" (official
    post-mortem, 25 Jun 2019).
    https://blog.synthetix.io/response-to-oracle-incident/
    — KRW feed 1,000x error averaged in with only 2 feeds live;
    >$1B paper profit, funds returned.
29. Cointelegraph, "Compound liquidator makes $4M as oracles post
    inflated DAI price" (26 Nov 2020).
    https://cointelegraph.com/news/compound-liquidator-makes-4m-as-oracles-post-inflated-dai-price
    — DAI ~$1.30–1.34 on Coinbase Pro; ~$89M liquidated; "no
    evidence to suggest active manipulation".
30. The Block, "Venus Protocol liquidations" (18–19 May 2021).
    https://www.theblock.co/news/defi/2021-05-19-bsc-venus-protocol-liquidations-xvs-token-possible-price-manipulation-105301
    — XVS ~$76 to ~$144; >$200M liquidated, ~$95–100M bad debt;
    attribution disputed.
31. CoinGecko Research, "Insights and Implications of the Mango
    Squeeze" (11 Oct 2022).
    https://www.coingecko.com/research/publications/insights-and-implications-of-the-mango-squeeze
    — MNGO ~$0.03 to ~$0.90 (oracle-reported); ~$110–116M
    borrowed; ~$67M returned. No official Mango post-mortem URL
    was verified.
32. Cointelegraph, "Are the bZx flash loan attacks signaling the
    end of DeFi" (Feb 2020).
    https://cointelegraph.com/features/are-the-bzx-flash-loan-attacks-signaling-the-end-of-defi
    — bZx ~$954k lost across two attacks; no live official bZx
    post-mortem URL was verified.
33. Proof of Talk, "Price Oracles: How They Work and Fail"
    (Terra/LUNA, May 2022).
    https://proofoftalk.io/blog/price-oracles-how-they-work-and-fail/
    — Chainlink LUNA/USD feed froze at its ~$0.107 minimum-price
    circuit breaker; Venus shortfall ~$11.2M (some sources
    ~$14.2M — uncertain).
34. UMA contracts docs, *OptimisticRewarder*.
    https://contracts.docs.umaproject.org/contracts/financial-templates/optimistic-rewarder/OptimisticRewarder
    — `_liveness`: "liveness period between submission and
    verification". Default 2-hour liveness and DVM vote parameters
    rest on this plus agreeing secondary sources; UMA official docs
    were not opened directly in this pass.
