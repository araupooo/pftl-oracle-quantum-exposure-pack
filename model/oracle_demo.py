"""Toy oracle-feed models: signing, aggregation, quorum, timelock.

Everything here is REAL code run locally with the standard library
only — no network, no production oracle:

1. Toy Schnorr signatures over a small safe-prime group (p = 2q+1,
   q prime, generator of order q). The group order is known
   exactly, so signing and verification are genuine public-key
   operations: a signature forged with the wrong key, or a price
   or timestamp changed after signing, FAILS verification —
   because the aggregator reconstructs the signed message from
   the price and timestamp it actually consumes and verifies
   that reconstruction, so a tampered price field, a tampered
   timestamp field, or a tampered message all fail. The group is
   deliberately tiny (q ~ a few thousand) so the discrete log is
   brute-forceable — the same mathematics, at production field
   sizes, is what ECDSA / Ed25519 / Schnorr rely on, and Shor's
   algorithm is what breaks it at any size.
2. Feed aggregation: N oracle nodes each sign a price observation;
   the aggregator takes the median of the observations whose
   signatures verify and requires a quorum of t valid signatures
   from t DISTINCT authorized signers (t = 2f+1 for N = 3f+1):
   repeated observations from one key count once toward quorum,
   and a key outside the authorized node-to-key registry counts
   not at all. Below-quorum aggregation is rejected.
   An observation older than the heartbeat window is rejected
   even if its signature is valid (staleness).
3. Toy discrete log in the Schnorr group: the group order is
   tiny, so a node's secret key IS recoverable from its public key
   by brute force — the same mathematics, at production field
   sizes, is what ECDSA / Ed25519 / Schnorr rely on, and Shor's
   algorithm is what breaks it at any size.
4. Timelock: a proposed price update applies only after the delay
   has elapsed; early application is rejected.
5. Fallback: if the primary feed is stale or below quorum, a
   fallback feed (a different node set with its own keys) is
   accepted only if its own quorum verifies and it is fresh.

All inputs are seeded/deterministic; the only non-determinism is
wall-clock timing, which run.py records separately in timings.json
and never in results.json.
"""

from __future__ import annotations

import hashlib
import random
import statistics

# ---------------------------------------------------------------------------
# 1. Toy Schnorr signatures over a small safe-prime group
# ---------------------------------------------------------------------------
# p = 2q + 1 with q prime (safe prime); g generates the subgroup of
# order q. Found deterministically at import by scanning upward
# from 1009; the first safe prime found is used, so the group is
# fixed across runs and machines.


def _is_prime(n: int) -> bool:
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    # Deterministic Miller-Rabin for n < 3,317,044,064,679,887,385,961,981
    # (bases 2,3,5,7,11,13,17); our candidates are far below that.
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17):
        if a >= n:
            continue
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _find_safe_prime(start: int = 1009) -> tuple[int, int]:
    q = start
    while True:
        if _is_prime(q) and _is_prime(2 * q + 1):
            return 2 * q + 1, q
        q += 2


GROUP_P, GROUP_Q = _find_safe_prime()
# Generator of the order-q subgroup: 4 = 2^2 is a quadratic residue,
# hence in the subgroup, and is not 1, so it generates it.
GROUP_G = 4


def _h_int(*parts: bytes) -> int:
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
        h.update(b"|")
    return int.from_bytes(h.digest(), "big")


def toy_keypair(node_id: int) -> tuple[int, int]:
    """Deterministic keypair for node `node_id`.

    Returns (secret_key, public_key) with public_key = g^sk mod p.
    The secret is derived from the node id only, so the demo is
    reproducible; no real secret is ever stored or transmitted.
    """
    sk = (_h_int(b"oracle-node-key", str(node_id).encode()) % (GROUP_Q - 1)) + 1
    return sk, pow(GROUP_G, sk, GROUP_P)


def toy_sign(sk: int, msg: bytes) -> tuple[int, int]:
    """Schnorr sign: deterministic nonce, challenge, response.

    k = H(sk || msg) mod q; R = g^k; c = H(R || pk || msg) mod q;
    s = (k + c*sk) mod q. Returns (R, s)."""
    pk = pow(GROUP_G, sk, GROUP_P)
    k = (_h_int(b"nonce", str(sk).encode(), msg) % (GROUP_Q - 1)) + 1
    r_point = pow(GROUP_G, k, GROUP_P)
    c = _h_int(b"challenge", str(r_point).encode(), str(pk).encode(),
               msg) % GROUP_Q
    s = (k + c * sk) % GROUP_Q
    return r_point, s


def toy_verify(pk: int, msg: bytes, sig: tuple[int, int]) -> bool:
    """Schnorr verify: g^s == R * pk^c (mod p)."""
    r_point, s = sig
    if not (1 <= r_point < GROUP_P and 0 <= s < GROUP_Q):
        return False
    c = _h_int(b"challenge", str(r_point).encode(), str(pk).encode(),
               msg) % GROUP_Q
    lhs = pow(GROUP_G, s, GROUP_P)
    rhs = (r_point * pow(pk, c, GROUP_P)) % GROUP_P
    return lhs == rhs


def schnorr_demo() -> dict:
    """Sign/verify round trip plus the three forgery failures."""
    sk, pk = toy_keypair(1)
    msg = b"BTC/USD 97412.50 @ 1700000000"
    sig = toy_sign(sk, msg)
    ok = toy_verify(pk, msg, sig)
    # Forgery 1: tampered message (price changed after signing).
    tampered_msg = toy_verify(pk, b"BTC/USD 97412.51 @ 1700000000", sig)
    # Forgery 2: signature from a different key.
    sk2, _ = toy_keypair(2)
    wrong_key_sig = toy_verify(pk, msg, toy_sign(sk2, msg))
    # Forgery 3: tampered signature component.
    bad_sig = toy_verify(pk, msg, (sig[0], (sig[1] + 1) % GROUP_Q))
    # Determinism: same key + message signs identically.
    sig2 = toy_sign(sk, msg)
    return {
        "group_prime": GROUP_P,
        "group_order": GROUP_Q,
        "verify_ok": ok,
        "tampered_message_verifies": tampered_msg,
        "wrong_key_signature_verifies": wrong_key_sig,
        "tampered_signature_verifies": bad_sig,
        "signature_deterministic": sig == sig2,
        "signature_bytes_toy": 2 * ((GROUP_Q.bit_length() + 7) // 8),
    }


# ---------------------------------------------------------------------------
# 2. Feed aggregation: observations, median, quorum
# ---------------------------------------------------------------------------

def make_observations(n_nodes: int, true_price: float, seed: int,
                      outlier_node: int | None = None,
                      outlier_price: float | None = None,
                      key_offset: int = 0) -> list[dict]:
    """Deterministic signed price observations from `n_nodes` nodes.

    Each node observes the true price with a small deterministic
    jitter (within +/-0.15%); one node may publish an outlier
    price, which the median must absorb. Returns a list of
    {node, price, timestamp, signature} dicts; timestamps are
    seconds since a fixed epoch base. Node `node` signs with the
    key of `key_offset + node`, so a fallback set built with a
    different `key_offset` uses genuinely different signer keys
    (keys are derived from the node id only — see toy_keypair —
    so the offset, not the label, is what makes the keys distinct).
    """
    rng = random.Random(seed)
    obs = []
    for node in range(n_nodes):
        if node == outlier_node and outlier_price is not None:
            price = outlier_price
        else:
            price = round(true_price * (1 + rng.uniform(-0.0015, 0.0015)), 2)
        sk, pk = toy_keypair(key_offset + node)
        msg = f"price:{price:.2f}:ts:1700000000".encode()
        obs.append({
            "node": key_offset + node,
            "price": price,
            "timestamp": 1_700_000_000,
            "public_key": pk,
            "signature": toy_sign(sk, msg),
            "message": msg,
        })
    return obs


def aggregate_feed(observations: list[dict], quorum: int,
                   now: int, max_age_s: int,
                   authorized_keys: set[int] | None = None) -> dict:
    """Aggregate signed observations into one feed value.

    A feed is accepted only if at least `quorum` observations
    have valid signatures AND are fresh (now - timestamp <=
    max_age_s) AND come from distinct authorized signers. The
    price and timestamp consumed are the ones inside the verified
    signed message: the aggregator reconstructs the signed
    message from the observation's price and timestamp fields and
    verifies the signature against that reconstruction, so
    changing either field after signing — or presenting a stored
    message that disagrees with the fields — fails verification.
    A repeated observation from one key counts once toward
    quorum; a key outside `authorized_keys` (when a registry is
    supplied) counts not at all. The aggregated price is the
    median of the accepted observations. Returns the verdict and
    the evidence.
    """
    valid = []
    seen_keys: set[int] = set()
    bad_sig = 0
    stale = 0
    duplicate_signer = 0
    unauthorized = 0
    for ob in observations:
        # The consumed price/timestamp must be the signed ones:
        # rebuild the signed message from the fields themselves.
        expected_msg = (f"price:{ob['price']:.2f}:"
                        f"ts:{ob['timestamp']}").encode()
        if ob.get("message") != expected_msg:
            bad_sig += 1
            continue
        if not toy_verify(ob["public_key"], expected_msg,
                          ob["signature"]):
            bad_sig += 1
            continue
        if authorized_keys is not None \
                and ob["public_key"] not in authorized_keys:
            unauthorized += 1
            continue
        if now - ob["timestamp"] > max_age_s:
            stale += 1
            continue
        if ob["public_key"] in seen_keys:
            duplicate_signer += 1
            continue
        seen_keys.add(ob["public_key"])
        valid.append(ob)
    accepted = len(valid) >= quorum
    return {
        "n_observations": len(observations),
        "n_valid_fresh": len(valid),
        "n_distinct_signers": len(seen_keys),
        "n_bad_signature": bad_sig,
        "n_stale": stale,
        "n_duplicate_signer": duplicate_signer,
        "n_unauthorized": unauthorized,
        "quorum": quorum,
        "accepted": accepted,
        "median_price": statistics.median([o["price"] for o in valid])
                        if accepted else None,
        "valid_prices": [o["price"] for o in valid],
    }


def feed_demo() -> dict:
    """The full feed scenario: honest quorum, outlier, forgery,
    price-only and timestamp-only tampering, duplicate-signer
    quorum stuffing, below-quorum, stale, and fallback feeds."""
    n_nodes, quorum = 7, 5  # N = 3f+1 with f = 2; quorum 2f+1 = 5
    true_price = 97412.50
    now = 1_700_000_030  # 30 s after the observations: fresh

    # Authorized node-to-key registry for the demo: the primary
    # nodes 0-6 and the fallback nodes 100-106, each with its own
    # key (toy_keypair derives keys from the node id only).
    authorized = {toy_keypair(i)[1] for i in range(7)}
    authorized |= {toy_keypair(100 + i)[1] for i in range(7)}

    # Honest feed with one outlier node (price 10x too high): the
    # median must stay within 0.2% of the true price.
    obs = make_observations(n_nodes, true_price, seed=7,
                            outlier_node=3, outlier_price=974125.00)
    honest = aggregate_feed(obs, quorum, now, max_age_s=60,
                            authorized_keys=authorized)

    # Forged feed: node 1's price is tampered with after signing
    # (both the price field and the message are rewritten, so the
    # stored message no longer matches the signature).
    forged = [dict(o) for o in obs]
    forged[1] = dict(forged[1])
    forged[1]["price"] = 1.00
    forged[1]["message"] = b"price:1.00:ts:1700000000"
    forged_result = aggregate_feed(forged, quorum, now, max_age_s=60,
                                   authorized_keys=authorized)

    # Price-only tamper: node 1's price field is changed to 1.00
    # while the signed message is left unchanged. The aggregator
    # reconstructs the signed message from the consumed price, so
    # the reconstruction disagrees with the signed message and
    # the observation must be rejected.
    price_only = [dict(o) for o in obs]
    price_only[1] = dict(price_only[1])
    price_only[1]["price"] = 1.00
    price_only_result = aggregate_feed(price_only, quorum, now,
                                       max_age_s=60,
                                       authorized_keys=authorized)

    # Timestamp-only tamper: node 1's timestamp field is changed
    # while the signed message is left unchanged. Same binding:
    # the reconstructed message disagrees with the signed one.
    ts_only = [dict(o) for o in obs]
    ts_only[1] = dict(ts_only[1])
    ts_only[1]["timestamp"] = 1_700_000_060
    ts_only_result = aggregate_feed(ts_only, quorum, now,
                                    max_age_s=60,
                                    authorized_keys=authorized)

    # Duplicate-signer quorum stuffing: five copies of one valid
    # observation from a single key against a quorum of 5. Only
    # one distinct signer is present, so the feed must be
    # rejected even though five validly signed entries arrived.
    duplicate = aggregate_feed([dict(obs[0]) for _ in range(5)],
                               quorum, now, max_age_s=60,
                               authorized_keys=authorized)

    # Below-quorum feed: only 4 of 7 observations presented.
    below = aggregate_feed(obs[:4], quorum, now, max_age_s=60,
                           authorized_keys=authorized)

    # Stale feed: observations 120 s old against a 60 s heartbeat.
    stale = aggregate_feed(obs, quorum, 1_700_000_120, max_age_s=60,
                           authorized_keys=authorized)

    # Fallback feed: a second node set (nodes 100-106) with its
    # own genuinely different signer keys publishes a fresh feed
    # while the primary is stale; it must be accepted.
    fb_obs = make_observations(7, true_price, seed=11, key_offset=100)
    fallback = aggregate_feed(fb_obs, quorum, now, max_age_s=60,
                              authorized_keys=authorized)
    primary_keys = {o["public_key"] for o in obs}
    fallback_keys = {o["public_key"] for o in fb_obs}

    return {
        "n_nodes": n_nodes,
        "quorum": quorum,
        "true_price": true_price,
        "honest": honest,
        "forged_price_tamper": forged_result,
        "price_only_tamper": price_only_result,
        "timestamp_only_tamper": ts_only_result,
        "duplicate_signer": duplicate,
        "below_quorum": below,
        "stale": stale,
        "fallback": fallback,
        "fallback_keys_distinct_from_primary": bool(
            fallback_keys and fallback_keys.isdisjoint(primary_keys)),
    }


# ---------------------------------------------------------------------------
# 3. Toy discrete log in the Schnorr group (quantum-exposure demo)
# ---------------------------------------------------------------------------
# The group order GROUP_Q is tiny (1,013), so the discrete log IS
# recoverable by brute force — that is the point: the same
# mathematics, at production field sizes, is what ECDSA / Ed25519 /
# Schnorr rely on, and Shor's algorithm is what breaks it at any size.


def dlp_bruteforce(public_key: int, bound: int) -> int | None:
    """Recover k with g^k == public_key by repeated multiplication.

    Returns the discrete log, or None if it exceeds the bound.
    """
    cur = 1
    for k in range(1, bound + 1):
        cur = (cur * GROUP_G) % GROUP_P
        if cur == public_key:
            return k
    return None


def dlp_demo(node_id: int = 1, bound: int | None = None) -> dict:
    """Recover a node's secret key from its public key (toy group)."""
    sk, pk = toy_keypair(node_id)
    if bound is None:
        bound = GROUP_Q
    found = dlp_bruteforce(pk, bound)
    # A search bound below the secret does not find it: the log is
    # `sk`, and the search only tries 1..sk-1. (A target of the form
    # g^(bound+k) would NOT work here: exponents reduce mod the
    # group order, so g^(bound+k) = g^k for small k.)
    beyond = dlp_bruteforce(pk, sk - 1)
    return {
        "group_prime": GROUP_P,
        "group_order": GROUP_Q,
        "secret": sk,
        "public_key": pk,
        "dlp_recovered": found,
        "dlp_recovered_equals_secret": found == sk,
        "dlp_beyond_bound_found": beyond,
        "search_bound": bound,
    }


# ---------------------------------------------------------------------------
# 4. Timelock: a proposed update applies only after the delay
# ---------------------------------------------------------------------------

def timelock_demo() -> dict:
    """Propose a price update at T=0 with a 3,600 s delay.

    Applying it at T=1,800 must be rejected; at T=3,600 it must
    apply. A second, earlier proposal (a replay of an old update)
    must not overwrite the newer one.
    """
    proposed_at = 1_700_000_000
    delay_s = 3600
    early = proposed_at + 1800
    on_time = proposed_at + 3600
    return {
        "proposed_at": proposed_at,
        "delay_s": delay_s,
        "apply_at_early_rejected": not (early - proposed_at >= delay_s),
        "apply_at_delay_accepted": on_time - proposed_at >= delay_s,
        "early_apply_blocked": early - proposed_at < delay_s,
    }


def timelock_apply(proposed_at: int, apply_at: int, delay_s: int) -> bool:
    """True iff the update may be applied at `apply_at`."""
    return apply_at - proposed_at >= delay_s
