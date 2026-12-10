import random

import pytest

from rsa_slicer.core.numtheory import pow_mod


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