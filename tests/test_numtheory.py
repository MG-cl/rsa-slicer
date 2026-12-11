import math
import random

import pytest

from rsa_slicer.core.numtheory import (
    crt,
    egcd,
    gen_prime,
    iroot,
    is_probable_prime,
    isqrt,
    modinv,
    pow_mod,
)


def test_small_known_values():
    assert pow_mod(2, 10, 1000) == 24
    assert pow_mod(5, 0, 7) == 1
    assert pow_mod(0, 5, 7) == 0


def test_mod_one():
    assert pow_mod(123, 456, 1) == 0


def test_matches_builtin_pow():
    rng = random.Random(1)
    for _ in range(500):
        b = rng.getrandbits(256)
        e = rng.getrandbits(256)
        m = rng.getrandbits(256) | 1
        assert pow_mod(b, e, m) == pow(b, e, m)


def test_invalid_inputs():
    with pytest.raises(ValueError):
        pow_mod(2, 3, 0)
    with pytest.raises(ValueError):
        pow_mod(2, -1, 7)


def test_egcd_identity():
    rng = random.Random(2)
    for _ in range(500):
        a = rng.getrandbits(128)
        b = rng.getrandbits(128)
        g, x, y = egcd(a, b)
        assert g == math.gcd(a, b)
        assert a * x + b * y == g


def test_modinv_known():
    assert modinv(3, 7) == 5
    assert modinv(1, 13) == 1


def test_modinv_matches_builtin():
    rng = random.Random(3)
    for _ in range(300):
        m = rng.getrandbits(128) | 1
        a = rng.getrandbits(128)
        if math.gcd(a, m) == 1:
            assert modinv(a, m) == pow(a, -1, m)
            assert (a * modinv(a, m)) % m == 1


def test_modinv_no_inverse():
    with pytest.raises(ValueError):
        modinv(6, 9)


def test_crt_known():
    # classic example: x = 2 mod 3, 3 mod 5, 2 mod 7  ->  x = 23
    assert crt([2, 3, 2], [3, 5, 7]) == 23


def test_crt_roundtrip():
    rng = random.Random(4)
    moduli = [1009, 1013, 1019, 1021]  # distinct primes, so pairwise coprime
    n_total = 1
    for m in moduli:
        n_total *= m
    for _ in range(200):
        x = rng.randrange(n_total)
        assert crt([x % m for m in moduli], moduli) == x


def test_crt_not_coprime():
    with pytest.raises(ValueError):
        crt([1, 2], [6, 9])


def test_isqrt_small():
    assert [isqrt(n) for n in range(0, 17)] == [0, 1, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 4]


def test_isqrt_matches_math():
    rng = random.Random(5)
    for _ in range(500):
        n = rng.getrandbits(rng.randint(1, 512))
        assert isqrt(n) == math.isqrt(n)
    for r in (10**30, 2**200 + 1):  # perfect squares and their neighbours
        assert isqrt(r * r) == r
        assert isqrt(r * r - 1) == r - 1
        assert isqrt(r * r + 1) == r


def test_isqrt_negative():
    with pytest.raises(ValueError):
        isqrt(-1)


def test_iroot_bounds():
    rng = random.Random(6)
    for _ in range(500):
        n = rng.getrandbits(rng.randint(1, 400))
        k = rng.randint(1, 10)
        r = iroot(n, k)
        assert r**k <= n < (r + 1) ** k


def test_iroot_perfect_powers():
    for k in (2, 3, 5, 17):
        for r in (2, 12345, 10**20 + 7):
            assert iroot(r**k, k) == r
            assert iroot(r**k - 1, k) == r - 1


def test_iroot_invalid():
    with pytest.raises(ValueError):
        iroot(-5, 3)
    with pytest.raises(ValueError):
        iroot(5, 0)


def _sieve(limit):
    flags = [True] * (limit + 1)
    flags[0] = flags[1] = False
    for i in range(2, math.isqrt(limit) + 1):
        if flags[i]:
            for j in range(i * i, limit + 1, i):
                flags[j] = False
    return flags


def test_primality_matches_sieve():
    flags = _sieve(10000)
    for n in range(-5, 10001):
        expected = n >= 0 and flags[n]
        assert is_probable_prime(n, rng=random.Random(n)) == expected


def test_carmichael_numbers_rejected():
    # Fermat-test liars: composite, yet a^(n-1) = 1 for coprime bases
    for n in (561, 1105, 1729, 2465, 2821, 6601, 8911, 3215031751):
        assert not is_probable_prime(n)


def test_known_large_primes():
    for e in (61, 89, 107, 127):
        assert is_probable_prime(2**e - 1)  # Mersenne primes


def test_large_composites():
    assert not is_probable_prime((2**61 - 1) * (2**89 - 1))
    assert not is_probable_prime(2**127 + 1)
    assert not is_probable_prime(10**30)


def test_gen_prime_bit_length_and_primality():
    rng = random.Random(7)
    for bits in (2, 3, 8, 16, 64, 256):
        p = gen_prime(bits, rng=rng)
        assert p.bit_length() == bits
        assert is_probable_prime(p)


def test_gen_prime_small_is_really_prime():
    flags = _sieve(1 << 16)
    rng = random.Random(8)
    for _ in range(50):
        assert flags[gen_prime(16, rng=rng)]


def test_gen_prime_invalid():
    with pytest.raises(ValueError):
        gen_prime(1)
        