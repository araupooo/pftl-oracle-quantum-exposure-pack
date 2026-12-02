"""Published parameters for oracle price-feed signing schemes.

Every number in this module is a SECONDARY figure: taken from the
standard, paper, or documentation named in the ``source`` field,
not measured in this environment. The benchmark runner
(model/run.py) computes report sizes from these published anchors
and formulas; the results are labelled COMPUTED-FROM-PUBLISHED in
outputs/results.json. The only MEASURED figures in this pack are
the toy-model outcomes and timings in outputs/results.json and
outputs/timings.json (toy Schnorr signatures, feed aggregation,
timelock, and toy discrete-log recovery), which are produced
locally by model/oracle_demo.py.

Size conventions:
  ECDSA secp256k1: raw signature (r||s) is 64 bytes; the Ethereum /
  Wormhole form adds the 1-byte recovery id ``v``, giving 65 bytes.
  This pack models the 65-byte form (the form that goes on chain),
  and records the 64-byte raw form in the notes.
  ECDSA P-256: raw signature (r||s) is 64 bytes; DER encoding is
  variable, ~70-72 bytes, and is NOT modelled (variable length).
  Ed25519: public key 32 bytes, signature 64 bytes (RFC 8032).
  ML-DSA: FIPS 204 Table 2 (pk / expanded sk / signature).
  The 32-byte seed that regenerates the expanded private key is
  recorded in the notes, not used as the sk size.
  SLH-DSA: FIPS 205 Table 2 (pk / signature). FIPS 205 does not
  tabulate a private-key size; the sk figures here are DERIVED
  from FIPS 205 section 3 (private key is 4n bytes) and are
  flagged as derived, not quoted.
  FROST / threshold ECDSA / aggregated Schnorr: one signature
  regardless of the number of signers (threshold schemes), so
  their report size does not grow with the quorum.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Signature-scheme registry: hardness assumption, sizes, Shor exposure.
# ---------------------------------------------------------------------------
# assumption_class: one of "discrete-log", "hash", "lattice".
# shor_vulnerable is derived from the class in oracle_models.py and
# cross-checked there; the literal below is the human-readable
# record and must agree with the derivation.
# kind: "per-signer" (one signature per signer in the report) or
#   "threshold" (one signature total, however many signers).
SCHEMES = {
    "ECDSA-secp256k1": {
        "family": "elliptic-curve signatures (Ethereum / Wormhole form)",
        "standard": "SEC 2 / FIPS 186-5; Wormhole VAA",
        "url": "https://wormhole.com/docs/protocol/infrastructure/vaas/",
        "assumption": "elliptic-curve discrete logarithm (secp256k1)",
        "assumption_class": "discrete-log",
        "shor_vulnerable": True,
        "kind": "per-signer",
        "pk_bytes": 33,
        "sk_bytes": 32,
        "sig_bytes": 65,
        "note": "65 bytes = r||s (64) + recovery id v (1); raw r||s "
                "alone is 64 bytes. Wormhole VAA: signature [65]byte.",
        "deployed": "Chainlink OCR on-chain reports (Ethereum), "
                    "Pyth routers, Wormhole guardian VAAs",
    },
    "ECDSA-P-256": {
        "family": "elliptic-curve signatures (NIST P-256)",
        "standard": "FIPS 186-5",
        "url": "https://doi.org/10.6028/NIST.FIPS.186-5",
        "assumption": "elliptic-curve discrete logarithm (P-256)",
        "assumption_class": "discrete-log",
        "shor_vulnerable": True,
        "kind": "per-signer",
        "pk_bytes": 33,
        "sk_bytes": 32,
        "sig_bytes": 64,
        "note": "64 bytes = raw r||s (32+32); DER encoding is "
                "variable, ~70-72 bytes, and is not modelled.",
        "deployed": "FROST(P-256) ciphersuite; generic ECDSA deployments",
    },
    "Ed25519": {
        "family": "Edwards-curve signatures",
        "standard": "RFC 8032",
        "url": "https://www.rfc-editor.org/rfc/rfc8032.txt",
        "assumption": "Edwards-curve discrete logarithm",
        "assumption_class": "discrete-log",
        "shor_vulnerable": True,
        "kind": "per-signer",
        "pk_bytes": 32,
        "sk_bytes": 32,
        "sig_bytes": 64,
        "note": "RFC 8032 section 7: public and private keys 32 "
                "octets; signatures 64 octets.",
        "deployed": "Chainlink OCR off-chain observations, XRPL "
                    "ed25519 accounts, Pyth publisher signatures "
                    "(optional)",
    },
    "Schnorr-secp256k1": {
        "family": "Schnorr signatures (single signer)",
        "standard": "BIP 340 (reference form); Chronicle Scribe",
        "url": "https://docs.chroniclelabs.org/Intro/Scribe/",
        "assumption": "elliptic-curve discrete logarithm",
        "assumption_class": "discrete-log",
        "shor_vulnerable": True,
        "kind": "per-signer",
        "pk_bytes": 32,
        "sk_bytes": 32,
        "sig_bytes": 64,
        "note": "64 bytes = R (32, x-only) || s (32). Chronicle "
                "Scribe aggregates Schnorr signatures into one "
                "super-signature authenticated via ECDSA.",
        "deployed": "Chronicle Scribe (aggregated form)",
    },
    "FROST-Ed25519": {
        "family": "threshold Schnorr (FROST)",
        "standard": "RFC 9591 (June 2024)",
        "url": "https://www.rfc-editor.org/info/rfc9591",
        "assumption": "Edwards-curve discrete logarithm, "
                      "threshold-shared key",
        "assumption_class": "discrete-log",
        "shor_vulnerable": True,
        "kind": "threshold",
        "pk_bytes": 32,
        "sk_bytes": 32,
        "sig_bytes": 64,
        "note": "FROST(Ed25519) signature is (R, z), 32+32 = 64 "
                "bytes — identical to a single-party Ed25519 "
                "signature and verifiable by an RFC 8032 verifier. "
                "Threshold cost is paid in signing rounds, not size.",
        "deployed": "Threshold signing deployments; no oracle "
                    "deployment verified in this pack",
    },
    "Threshold-ECDSA-secp256k1": {
        "family": "threshold ECDSA (GG18 / CGGMP21 lineage)",
        "standard": "GG18; CGGMP21, ACM CCS 2020",
        "url": "https://dfns.co/article/cggmp21-in-rust-at-last",
        "assumption": "elliptic-curve discrete logarithm, "
                      "threshold-shared key",
        "assumption_class": "discrete-log",
        "shor_vulnerable": True,
        "kind": "threshold",
        "pk_bytes": 33,
        "sk_bytes": 32,
        "sig_bytes": 64,
        "note": "Output is a standard ECDSA (r, s) pair, 64 bytes "
                "raw — indistinguishable from a single-signer "
                "signature. Threshold cost is paid in MPC rounds, "
                "not size.",
        "deployed": "MPC wallet signing; no oracle deployment "
                    "verified in this pack",
    },
    "Schnorr-aggregated": {
        "family": "aggregated Schnorr (Scribe-style super-signature)",
        "standard": "Chronicle Scribe documentation",
        "url": "https://docs.chroniclelabs.org/Intro/Scribe/",
        "assumption": "elliptic-curve discrete logarithm",
        "assumption_class": "discrete-log",
        "shor_vulnerable": True,
        "kind": "threshold",
        "pk_bytes": 32,
        "sk_bytes": 32,
        "sig_bytes": 64,
        "note": "One 64-byte super-signature however many signers; "
                "Scribe authenticates it via ECDSA on chain. The "
                "64-byte size is a model assumption (Schnorr (R, s) "
                "32+32, BIP 340 form); Chronicle docs state the "
                "aggregation, not the byte size.",
        "deployed": "Chronicle Scribe",
    },
    "Threshold-ML-DSA-87": {
        "family": "threshold ML-DSA (research stage)",
        "standard": "Mithril (ePrint 2026/013); Quorus "
                    "(ePrint 2025/1163)",
        "url": "https://eprint.iacr.org/2026/013.pdf",
        "assumption": "Module-LWE / Module-SIS, threshold-shared key",
        "assumption_class": "lattice",
        "shor_vulnerable": False,
        "kind": "threshold",
        "pk_bytes": 2592,
        "sk_bytes": 4896,
        "sig_bytes": 4627,
        "note": "Research stage — no NIST threshold standard. "
                "Issued signatures verify as ordinary ML-DSA-87, "
                "so on-chain size is unchanged (4,627 bytes); the "
                "threshold cost is paid in interactive "
                "communication (tens of KB to ~1 MB per party), "
                "not in signature size.",
        "deployed": "None (research prototypes only)",
    },
    "ML-DSA-44": {
        "family": "lattice signatures (FIPS 204)",
        "standard": "NIST FIPS 204, Table 2",
        "url": "https://doi.org/10.6028/NIST.FIPS.204",
        "assumption": "Module-LWE / Module-SIS",
        "assumption_class": "lattice",
        "shor_vulnerable": False,
        "kind": "per-signer",
        "pk_bytes": 1312,
        "sk_bytes": 2560,
        "sig_bytes": 2420,
        "security_category": 2,
        "note": "FIPS 204 Table 2 (verified live 2 Dec 2026). "
                "Expanded private key 2,560 bytes; a 32-byte seed "
                "suffices to regenerate it.",
        "deployed": "Standardised Aug 2024; no oracle deployment "
                    "verified in this pack",
    },
    "ML-DSA-65": {
        "family": "lattice signatures (FIPS 204)",
        "standard": "NIST FIPS 204, Table 2",
        "url": "https://doi.org/10.6028/NIST.FIPS.204",
        "assumption": "Module-LWE / Module-SIS",
        "assumption_class": "lattice",
        "shor_vulnerable": False,
        "kind": "per-signer",
        "pk_bytes": 1952,
        "sk_bytes": 4032,
        "sig_bytes": 3309,
        "security_category": 3,
        "note": "FIPS 204 Table 2 (verified live 2 Dec 2026). "
                "Expanded private key 4,032 bytes; a 32-byte seed "
                "suffices to regenerate it.",
        "deployed": "Standardised Aug 2024; no oracle deployment "
                    "verified in this pack",
    },
    "ML-DSA-87": {
        "family": "lattice signatures (FIPS 204)",
        "standard": "NIST FIPS 204, Table 2",
        "url": "https://doi.org/10.6028/NIST.FIPS.204",
        "assumption": "Module-LWE / Module-SIS",
        "assumption_class": "lattice",
        "shor_vulnerable": False,
        "kind": "per-signer",
        "pk_bytes": 2592,
        "sk_bytes": 4896,
        "sig_bytes": 4627,
        "security_category": 5,
        "note": "FIPS 204 Table 2 (verified live 2 Dec 2026). "
                "Expanded private key 4,896 bytes; a 32-byte seed "
                "suffices to regenerate it.",
        "deployed": "Standardised Aug 2024; no oracle deployment "
                    "verified in this pack",
    },
    "SLH-DSA-128s": {
        "family": "hash-based signatures (FIPS 205, small)",
        "standard": "NIST FIPS 205, Table 2",
        "url": "https://doi.org/10.6028/NIST.FIPS.205",
        "assumption": "hash-function security (SPHINCS+)",
        "assumption_class": "hash",
        "shor_vulnerable": False,
        "kind": "per-signer",
        "pk_bytes": 32,
        "sk_bytes": 64,
        "sig_bytes": 7856,
        "security_category": 1,
        "sk_derived": True,
        "note": "FIPS 205 Table 2: pk 32, sig 7,856 bytes. "
                "Private key 64 bytes DERIVED from FIPS 205 "
                "section 3 (sk is 4n bytes, n=16), not tabulated.",
        "deployed": "Standardised Aug 2024; no oracle deployment "
                    "verified in this pack",
    },
    "SLH-DSA-128f": {
        "family": "hash-based signatures (FIPS 205, fast)",
        "standard": "NIST FIPS 205, Table 2",
        "url": "https://doi.org/10.6028/NIST.FIPS.205",
        "assumption": "hash-function security (SPHINCS+)",
        "assumption_class": "hash",
        "shor_vulnerable": False,
        "kind": "per-signer",
        "pk_bytes": 32,
        "sk_bytes": 64,
        "sig_bytes": 17088,
        "security_category": 1,
        "sk_derived": True,
        "note": "FIPS 205 Table 2: pk 32, sig 17,088 bytes. "
                "Private key 64 bytes derived from FIPS 205 "
                "section 3 (sk is 4n bytes, n=16).",
        "deployed": "Standardised Aug 2024; no oracle deployment "
                    "verified in this pack",
    },
    "SLH-DSA-192s": {
        "family": "hash-based signatures (FIPS 205, small)",
        "standard": "NIST FIPS 205, Table 2",
        "url": "https://doi.org/10.6028/NIST.FIPS.205",
        "assumption": "hash-function security (SPHINCS+)",
        "assumption_class": "hash",
        "shor_vulnerable": False,
        "kind": "per-signer",
        "pk_bytes": 48,
        "sk_bytes": 96,
        "sig_bytes": 16224,
        "security_category": 3,
        "sk_derived": True,
        "note": "FIPS 205 Table 2: pk 48, sig 16,224 bytes. "
                "Private key 96 bytes derived from FIPS 205 "
                "section 3 (sk is 4n bytes, n=24).",
        "deployed": "Standardised Aug 2024; no oracle deployment "
                    "verified in this pack",
    },
    "SLH-DSA-192f": {
        "family": "hash-based signatures (FIPS 205, fast)",
        "standard": "NIST FIPS 205, Table 2",
        "url": "https://doi.org/10.6028/NIST.FIPS.205",
        "assumption": "hash-function security (SPHINCS+)",
        "assumption_class": "hash",
        "shor_vulnerable": False,
        "kind": "per-signer",
        "pk_bytes": 48,
        "sk_bytes": 96,
        "sig_bytes": 35664,
        "security_category": 3,
        "sk_derived": True,
        "note": "FIPS 205 Table 2: pk 48, sig 35,664 bytes. "
                "Private key 96 bytes derived from FIPS 205 "
                "section 3 (sk is 4n bytes, n=24).",
        "deployed": "Standardised Aug 2024; no oracle deployment "
                    "verified in this pack",
    },
    "SLH-DSA-256s": {
        "family": "hash-based signatures (FIPS 205, small)",
        "standard": "NIST FIPS 205, Table 2",
        "url": "https://doi.org/10.6028/NIST.FIPS.205",
        "assumption": "hash-function security (SPHINCS+)",
        "assumption_class": "hash",
        "shor_vulnerable": False,
        "kind": "per-signer",
        "pk_bytes": 64,
        "sk_bytes": 128,
        "sig_bytes": 29792,
        "security_category": 5,
        "sk_derived": True,
        "note": "FIPS 205 Table 2: pk 64, sig 29,792 bytes. "
                "Private key 128 bytes derived from FIPS 205 "
                "section 3 (sk is 4n bytes, n=32).",
        "deployed": "Standardised Aug 2024; no oracle deployment "
                    "verified in this pack",
    },
    "SLH-DSA-256f": {
        "family": "hash-based signatures (FIPS 205, fast)",
        "standard": "NIST FIPS 205, Table 2",
        "url": "https://doi.org/10.6028/NIST.FIPS.205",
        "assumption": "hash-function security (SPHINCS+)",
        "assumption_class": "hash",
        "shor_vulnerable": False,
        "kind": "per-signer",
        "pk_bytes": 64,
        "sk_bytes": 128,
        "sig_bytes": 49856,
        "security_category": 5,
        "sk_derived": True,
        "note": "FIPS 205 Table 2: pk 64, sig 49,856 bytes. "
                "Private key 128 bytes derived from FIPS 205 "
                "section 3 (sk is 4n bytes, n=32).",
        "deployed": "Standardised Aug 2024; no oracle deployment "
                    "verified in this pack",
    },
}

# ---------------------------------------------------------------------------
# Oracle designs: how live price feeds sign and aggregate (verified
# from the primary documentation named in each entry; gaps are
# stated in the entry, not papered over).
# ---------------------------------------------------------------------------
ORACLE_DESIGNS = {
    "Chainlink-OCR": {
        "signing_offchain": "Ed25519 (EdDSA) observations",
        "signing_onchain": "ECDSA secp256k1 on Ethereum; Ed25519 on Solana",
        "quorum_rule": "n = 3f+1; a report signed by f+1 oracles is attested",
        "aggregation": "median of observations, exposed with block timestamp and round ID",
        "freshness": "deviation threshold + heartbeat threshold trigger new rounds",
        "source": "Chainlink docs (off-chain reporting); libocr Go package docs; OCR3 paper (Feb 2025)",
        "urls": [
            "https://docs.chain.link/architecture-overview/off-chain-reporting?parent=dataFeeds",
            "https://pkg.go.dev/github.com/GoPlugin/libocr/offchainreporting/types",
        ],
        "gap": "Per-feed deviation/heartbeat numbers (e.g. ETH/USD 0.5%/1h) are not in the docs text and are not cited here. No Data Feeds timelock was found in the docs.",
    },
    "Pyth-Pro": {
        "signing_offchain": "ECDSA secp256k1 (5 routers sign a Merkle root of aggregates)",
        "signing_onchain": "ECDSA secp256k1, 3-of-5 router signatures",
        "quorum_rule": "3 of 5 routers (since 26 Aug 2026); before that, Wormhole guardians 13 of 19",
        "aggregation": "median prices, confidence intervals from interquartile range, stale publisher data removed",
        "freshness": "verifyUpdate checks signature and fee but NOT age; integrators must enforce a freshness threshold (getPriceNoOlderThan)",
        "source": "Pyth docs (price aggregation; best practices)",
        "urls": [
            "https://docs.pyth.network/price-feeds/core/how-pyth-works/price-aggregation",
            "https://docs.pyth.network/pro/best-practices",
        ],
        "gap": "The 3-votes-per-publisher aggregation detail is from the Pyth whitepaper v2.0 (search-verified, not opened directly).",
    },
    "API3-dAPI": {
        "signing_offchain": "signed by the airnode wallet (algorithm NOT named in the docs)",
        "signing_onchain": "signed data verified on-chain via Api3ServerV1 (updateBeaconWithSignedData)",
        "quorum_rule": "beacon set aggregates multiple first-party beacons; no quorum number stated in the docs",
        "aggregation": "beacon-set aggregation of constituent beacon values and timestamps (function not stated in the docs)",
        "freshness": "deviation threshold and heartbeat interval trigger updates",
        "source": "API3 docs (data feeds)",
        "urls": [
            "https://docs.api3.org/oev/in-depth/data-feeds/",
        ],
        "gap": "The signature algorithm is NOT named in the docs; ECDSA secp256k1 is an inference only and is NOT asserted here. The aggregation function (median vs mean) is not stated in the docs.",
    },
    "XRPL-Price-Oracle": {
        "signing_offchain": "none per price: an OracleSet transaction is signed with the Owner account's key (secp256k1 or Ed25519)",
        "signing_onchain": "OracleSet transaction signature; multi-signing recommended on the Owner account",
        "quorum_rule": "no in-protocol quorum: one Owner per Oracle object; consumers aggregate across 1-200 oracles",
        "aggregation": "get_aggregate_price returns mean, median, and trimmed mean (trim 1-25%)",
        "freshness": "LastUpdateTime must be within 300 seconds (5 minutes) of the ledger's close time; pairs omitted from an update are removed as out of date",
        "source": "XRPL docs (Oracle ledger entry; OracleSet; get_aggregate_price); XLS-47",
        "urls": [
            "https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/oracle",
            "https://xrpl.org/docs/references/protocol/transactions/types/oracleset",
            "https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/path-and-order-book-methods/get_aggregate_price",
        ],
        "gap": "One Oracle object holds up to 10 asset pairs. Mainnet enablement date not verified from xrpl.org in this pack.",
    },
    "Chronicle-Scribe": {
        "signing_offchain": "aggregated Schnorr signatures into one super-signature",
        "signing_onchain": "super-signature authenticated via ECDSA",
        "quorum_rule": "not stated on the primary docs page checked",
        "aggregation": "Schnorr key/signature aggregation (single super-signature however many signers)",
        "freshness": "not stated on the primary docs page checked",
        "source": "Chronicle docs (Scribe)",
        "urls": [
            "https://docs.chroniclelabs.org/Intro/Scribe/",
        ],
        "gap": "Quorum/threshold numbers, the curve used, and the optimistic-update challenge period were not on the primary docs page and are not cited here.",
    },
    "RedStone-Pull": {
        "signing_offchain": "algorithm NOT named on the docs page checked (vendor lists ECDSA, Ed25519, BLS threshold as supported)",
        "signing_onchain": "signatures verified on-chain against an authorised-signer list",
        "quorum_rule": "configurable unique-signer threshold (getUniqueSignersThreshold)",
        "aggregation": "median by default (aggregateValues); timestamp validation (isTimestampValid)",
        "freshness": "timestamp validation is configurable per integration",
        "source": "RedStone docs (pull model)",
        "urls": [
            "https://docs.redstone.finance/docs/dapps/redstone-pull/",
        ],
        "gap": "The default signing algorithm is NOT named in the docs page checked; ECDSA secp256k1 as the default is an inference only and is NOT asserted here.",
    },
}

# ---------------------------------------------------------------------------
# Report-size model.
# ---------------------------------------------------------------------------
# A report is a fixed header plus one signature per signer in the
# quorum (per-signer schemes) or one signature total (threshold /
# aggregated schemes). The header is 96 bytes by model assumption:
# 32-byte price + 8-byte timestamp + 32-byte round/config id +
# 24-byte feed identifier. Signer public keys are assumed
# registered in the on-chain configuration (as in Chainlink OCR
# configs and Pyth router sets), so they are NOT in the per-report
# bytes; the with-keys variant adds quorum x pk_bytes for
# per-signer schemes, or one pk_bytes for threshold / aggregated
# schemes, and is recorded alongside, so the assumption is
# visible, not hidden.
REPORT_HEADER_BYTES = 96

# Model oracle-network sizes (NOT claimed deployments): n = 3f+1
# with attestation quorum f+1 (the OCR rule), plus the two
# documented fixed quorums (Pyth 3-of-5, Wormhole 13-of-19) and the
# single-owner XRPL case.
MODEL_NETWORKS = {
    "DON-7": {"n": 7, "quorum": 3, "basis": "OCR attestation f+1, f=2"},
    "DON-19": {"n": 19, "quorum": 7, "basis": "OCR attestation f+1, f=6"},
    "DON-31": {"n": 31, "quorum": 11, "basis": "OCR attestation f+1, f=10"},
    "Pyth-5": {"n": 5, "quorum": 3, "basis": "Pyth Pro 3-of-5 routers"},
    "Wormhole-19": {"n": 19, "quorum": 13, "basis": "Wormhole guardians 13-of-19"},
    "XRPL-single": {"n": 1, "quorum": 1, "basis": "single Owner per Oracle object"},
}

# Update-cadence scenarios for the daily-cost sketch (model
# scenarios, not measured feed cadences): hourly push updates and
# per-minute push updates.
UPDATE_SCENARIOS = {"hourly": 24, "per-minute": 1440}

# Staleness scenarios for the exposure-window sketch: the longest a
# forged or stale price can sit on chain before the next update is
# bounded by the heartbeat interval (model parameter).
HEARTBEAT_SCENARIOS_S = [60, 3600]

# ---------------------------------------------------------------------------
# Timing label: the local toy-model timings are NOT production
# performance. This literal is the fail-closed anchor: run.py's
# cross-check compares the recorded label against REQUIRED_TIMING_LABEL
# (defined in run.py), and the mutation tests flip this value and must
# trip xcheck/timing-label-source.
# ---------------------------------------------------------------------------
TIMING_LABEL = "toy-model local timings (pure-Python toy Schnorr signatures, feed aggregation and small-group discrete-log demos); NOT production oracle performance"

# Local toy-model benchmark configuration (deterministic sample counts).
TOY_CONFIG = {
    "feed_nodes": [7, 31],
    "feed_quorum": 5,
    "feed_true_price": 97412.50,
    "feed_seed": 7,
    "schnorr_reps": 200,
    "feed_reps": 5,
    "dlp_reps": 3,
    "dlp_node": 1,
    "timelock_delay_s": 3600,
    "heartbeat_s": 60,
}
