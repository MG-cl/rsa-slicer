"""Weak-key generators: one per attack, each returns ground truth for tests.

Every generator returns a dict shaped like the `params` the attacks will use
(keys "n", "e", "c") plus a "truth" dict holding the secrets to check against.
"""

import random as _random

from rsa_slicer.core.numtheory import egcd, gen_prime, is_probable_prime, modinv
from rsa_slicer.core.rsa import RSAKey, encrypt, keygen

_EXPONENTS = (3, 5, 7, 11, 13, 17, 257, 65537)  # distinct primes, so pairwise coprime


def _rng(rng):
    return rng or _random.SystemRandom()


def _next_prime(n: int) -> int:
    n |= 1                      # make it odd
    while not is_probable_prime(n):
        n += 2
    return n


def _make_key(p: int, q: int, e: int) -> RSAKey:
    phi = (p - 1) * (q - 1)
    if egcd(e, phi)[0] != 1:
        raise ValueError("e is not invertible mod phi")
    return RSAKey(n=p * q, e=e, d=modinv(e, phi), p=p, q=q)


def _single_case(name: str, key: RSAKey, m: int, **extra) -> dict:
    return {
        "name": name,
        "n": key.n,
        "e": key.e,
        "c": encrypt(m, key.e, key.n),
        "truth": {"p": key.p, "q": key.q, "d": key.d, "m": m, **extra},
    }


def gen_small_factor_key(bits=128, small_bits=16, e=65537, rng=None) -> dict:
    """n has one tiny prime factor, so trial division finds it."""
    rng = _rng(rng)
    while True:
        p = gen_prime(small_bits, rng=rng)
        q = gen_prime(bits - small_bits, rng=rng)
        if p != q and egcd(e, (p - 1) * (q - 1))[0] == 1:
            key = _make_key(p, q, e)
            return _single_case("small_factor", key, rng.randrange(2, key.n))


def gen_fermat_key(bits=512, gap_bits=16, e=65537, rng=None) -> dict:
    """p and q are close together, so Fermat's method converges fast."""
    rng = _rng(rng)
    while True:
        p = gen_prime(bits // 2, rng=rng)
        q = _next_prime(p + 2 + rng.getrandbits(gap_bits))
        if egcd(e, (p - 1) * (q - 1))[0] == 1:
            key = _make_key(p, q, e)
            return _single_case("fermat", key, rng.randrange(2, key.n), gap=q - p)


def gen_small_e_key(bits=1024, e=3, rng=None) -> dict:
    """Small e and a short message: m**e < n, so no modular wraparound."""
    rng = _rng(rng)
    key = keygen(bits, e=e, rng=rng)
    k = (bits - 1) // e                     # guarantees m**e < 2**(bits-1) <= n
    m = rng.randrange(2, 1 << k)
    return _single_case("small_e", key, m)


def gen_hastad_case(bits=512, e=3, rng=None) -> dict:
    """Same message sent to e recipients with the same small e."""
    rng = _rng(rng)
    keys = []
    while len(keys) < e:
        k = keygen(bits, e=e, rng=rng)
        if all(egcd(k.n, o.n)[0] == 1 for o in keys):
            keys.append(k)
    m = rng.getrandbits(bits - 8) | (1 << (bits - 9))   # big enough that m**e wraps
    return {
        "name": "hastad",
        "n": [k.n for k in keys],
        "e": e,
        "c": [encrypt(m, k.e, k.n) for k in keys],
        "truth": {"m": m},
    }


def gen_common_modulus_case(bits=512, rng=None) -> dict:
    """One message encrypted under the same n with two coprime exponents."""
    rng = _rng(rng)
    half = bits // 2
    while True:
        p = gen_prime(half, rng=rng)
        q = gen_prime(half, rng=rng)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        usable = [e for e in _EXPONENTS if egcd(e, phi)[0] == 1]
        if len(usable) >= 2:
            break
    e1, e2 = rng.sample(usable, 2)
    n = p * q
    m = rng.randrange(2, n)
    return {
        "name": "common_modulus",
        "n": n,
        "e": [e1, e2],
        "c": [encrypt(m, e1, n), encrypt(m, e2, n)],
        "truth": {"m": m, "p": p, "q": q},
    }


def gen_shared_prime_case(bits=512, count=2, e=65537, rng=None) -> dict:
    """Several moduli that share the prime p, so gcd(n1, n2) reveals it."""
    rng = _rng(rng)
    half = bits // 2
    while True:
        p = gen_prime(half, rng=rng)
        if egcd(e, p - 1)[0] == 1:
            break
    qs = []
    while len(qs) < count:
        q = gen_prime(half, rng=rng)
        if q != p and q not in qs and egcd(e, q - 1)[0] == 1:
            qs.append(q)
    keys = [_make_key(p, q, e) for q in qs]
    return {
        "name": "shared_prime",
        "n": [k.n for k in keys],
        "e": e,
        "truth": {"p": p, "qs": qs},
    }