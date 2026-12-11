import math
import random

from rsa_slicer.core.numtheory import crt, egcd, iroot, isqrt, modinv, pow_mod
from rsa_slicer.core.rsa import decrypt
from rsa_slicer.core.weakkeys import (
    gen_common_modulus_case,
    gen_fermat_key,
    gen_hastad_case,
    gen_pm1_key,
    gen_shared_prime_case,
    gen_small_e_key,
    gen_small_factor_key,
    gen_wiener_key,
)


def test_small_factor_key():
    case = gen_small_factor_key(bits=128, small_bits=16, rng=random.Random(1))
    t = case["truth"]
    assert case["n"] == t["p"] * t["q"]
    assert t["p"] < 2**16
    # trial division finds the small factor
    found = next(f for f in range(2, 2**16) if case["n"] % f == 0)
    assert found == t["p"]
    assert decrypt(case["c"], t["d"], case["n"]) == t["m"]


def test_fermat_key():
    case = gen_fermat_key(bits=256, rng=random.Random(2))
    n, t = case["n"], case["truth"]
    a = isqrt(n)
    if a * a < n:
        a += 1
    steps = 0
    while True:
        steps += 1
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            break
        a += 1
    assert steps < 10
    assert {a - b, a + b} == {t["p"], t["q"]}


def test_small_e_key():
    case = gen_small_e_key(bits=256, e=3, rng=random.Random(3))
    t = case["truth"]
    assert t["m"] ** case["e"] < case["n"]  # no wraparound
    assert iroot(case["c"], case["e"]) == t["m"]


def test_hastad_case():
    case = gen_hastad_case(bits=256, e=3, rng=random.Random(4))
    m = case["truth"]["m"]
    assert m ** case["e"] > max(case["n"])  # it does wrap around
    combined = crt(case["c"], case["n"])
    assert iroot(combined, case["e"]) == m


def test_common_modulus_case():
    case = gen_common_modulus_case(bits=256, rng=random.Random(5))
    n = case["n"]
    e1, e2 = case["e"]
    c1, c2 = case["c"]
    g, a, b = egcd(e1, e2)
    assert g == 1

    def power(c, k):  # c**k mod n, k may be negative
        return pow_mod(c, k, n) if k >= 0 else pow_mod(modinv(c, n), -k, n)

    assert (power(c1, a) * power(c2, b)) % n == case["truth"]["m"]


def test_shared_prime_case():
    case = gen_shared_prime_case(bits=256, count=3, rng=random.Random(6))
    ns, p = case["n"], case["truth"]["p"]
    assert len(set(ns)) == 3
    for i in range(3):
        for j in range(i + 1, 3):
            assert math.gcd(ns[i], ns[j]) == p


def test_pm1_key():
    case = gen_pm1_key(bits=256, bound=1000, rng=random.Random(7))
    n, t = case["n"], case["truth"]
    assert math.factorial(case["truth"]["bound"]) % (t["p"] - 1) == 0
    # Pollard's p-1 with base 2: after step k, a = 2**(k!) mod n
    a, found = 2, None
    for k in range(2, t["bound"] + 1):
        a = pow(a, k, n)
        g = math.gcd(a - 1, n)
        if 1 < g < n:
            found = g
            break
    assert found == t["p"]


def _convergents(num, den):
    """Yield (k, d) convergents of num/den."""
    cf = []
    while den:
        q = num // den
        cf.append(q)
        num, den = den, num - q * den
    h2, h1 = 0, 1
    k2, k1 = 1, 0
    for q in cf:
        h2, h1 = h1, q * h1 + h2
        k2, k1 = k1, q * k1 + k2
        yield h1, k1


def test_wiener_key():
    case = gen_wiener_key(bits=512, rng=random.Random(8))
    n, e, t = case["n"], case["e"], case["truth"]
    assert t["d"] < isqrt(isqrt(n)) // 3
    recovered = None
    for k, d in _convergents(e, n):
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1  # p + q
        disc = s * s - 4 * n  # (p - q)**2
        if disc < 0:
            continue
        r = isqrt(disc)
        if r * r == disc:
            recovered = (d, (s + r) // 2, (s - r) // 2)
            break
    assert recovered is not None
    d, p, q = recovered
    assert d == t["d"]
    assert {p, q} == {t["p"], t["q"]}