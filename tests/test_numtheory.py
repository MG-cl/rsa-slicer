import math
import random

import pytest

from rsa_slicer.core.numtheory import egcd, modinv, pow_mod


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