"""Weak-key generators: one per attack, each returns ground truth for tests.

Every generator returns a dict shaped like the `params` the attacks will use
(keys "n", "e", "c") plus a "truth" dict holding the secrets to check against.
"""

import random as _random

from rsa_slicer.core.numtheory import egcd, gen_prime, is_probable_prime, isqrt, modinv
from rsa_slicer.core.rsa import RSAKey, encrypt, keygen

_EXPONENTS = (3, 5, 7, 11, 13, 17, 257, 65537)  # distinct primes, so pairwise coprime


def _rng(rng):
    return rng or _random.SystemRandom()


def _next_prime(n: int) -> int:
    n |= 1  # make it odd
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
    k = (bits - 1) // e  # guarantees m**e < 2**(bits-1) <= n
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
    m = rng.getrandbits(bits - 8) | (1 << (bits - 9))  # big enough that m**e wraps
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


def _primes_below(limit: int) -> list[int]:
    flags = [True] * limit
    flags[0:2] = [False, False]
    for i in range(2, int(limit**0.5) + 1):
        if flags[i]:
            for j in range(i * i, limit, i):
                flags[j] = False
    return [i for i, ok in enumerate(flags) if ok]


def gen_pm1_key(bits=256, bound=1000, e=65537, rng=None) -> dict:
    """p - 1 is a product of distinct primes below `bound`, so p - 1 divides bound!
    and Pollard's p-1 finds p after at most `bound` exponent steps."""
    rng = _rng(rng)
    half = bits // 2
    small = [r for r in _primes_below(bound) if r > 2]
    while True:
        rng.shuffle(small)
        prod = 1
        for r in small:
            prod *= r
            if prod.bit_length() >= half - 1:
                break
        p = 2 * prod + 1
        if p.bit_length() != half or not is_probable_prime(p):
            continue
        q = gen_prime(half, rng=rng)
        if q != p and egcd(e, (p - 1) * (q - 1))[0] == 1:
            key = _make_key(p, q, e)
            return _single_case("pollard_p_minus_1", key, rng.randrange(2, key.n), bound=bound)


def gen_wiener_key(bits=512, rng=None) -> dict:
    """Private exponent d < n**0.25 / 3, so Wiener's continued-fraction attack works.

    We pick d first and derive e = d^-1 mod phi, so e is huge (about the size of n).
    """
    rng = _rng(rng)
    half = bits // 2
    while True:
        p = gen_prime(half, rng=rng)
        q = gen_prime(half, rng=rng)
        if p == q:
            continue
        n = p * q
        bound = isqrt(isqrt(n)) // 3  # Wiener's limit
        if bound < 16:
            continue
        phi = (p - 1) * (q - 1)
        d = rng.randrange(bound // 2, bound) | 1
        if d >= bound or egcd(d, phi)[0] != 1:
            continue
        key = RSAKey(n=n, e=modinv(d, phi), d=d, p=p, q=q)
        return _single_case("wiener", key, rng.randrange(2, n))


def gen_franklin_reiter_case(bits=512, e=3, rng=None) -> dict:
    """Two related messages (m2 = a*m1 + b) encrypted under the same key and e."""
    rng = _rng(rng)
    key = keygen(bits, e=e, rng=rng)
    a = rng.randrange(1, key.n)
    while egcd(a, key.n)[0] != 1:
        a = rng.randrange(1, key.n)
    b = rng.randrange(0, key.n)
    m1 = rng.randrange(2, key.n)
    m2 = (a * m1 + b) % key.n
    return {
        "name": "franklin_reiter",
        "n": key.n,
        "e": key.e,
        "c": encrypt(m1, key.e, key.n),
        "extras": {"c2": encrypt(m2, key.e, key.n), "a": a, "b": b},
        "truth": {"m1": m1, "m2": m2, "p": key.p, "q": key.q, "d": key.d},
    }