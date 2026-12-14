import random

from rsa_slicer.attacks.franklin_reiter import (
    FranklinReiter,
    franklin_reiter,
    poly_divmod,
    poly_gcd,
    poly_mul,
    poly_trim,
)
from rsa_slicer.core.numtheory import modinv
from rsa_slicer.core.rsa import keygen
from rsa_slicer.core.weakkeys import gen_franklin_reiter_case


def _params(case):
    return {"n": case["n"], "e": case["e"], "c": case["c"], "extras": case["extras"]}


# ---------------------------------------------------------------- polynomial arithmetic

def test_poly_mul_and_divmod_small_field():
    n = 101
    # (x+2)*(x+3) = x^2 + 5x + 6
    prod = poly_mul([2, 1], [3, 1], n)
    assert prod == [6, 5, 1]
    q, r = poly_divmod(prod, [2, 1], n)
    assert q == [3, 1]
    assert r == [0]


def test_poly_gcd_extracts_common_root():
    n = 101
    # (x-5)(x-7) and (x-5)(x-9) share the factor (x-5)
    p1 = poly_mul([(-5) % n, 1], [(-7) % n, 1], n)
    p2 = poly_mul([(-5) % n, 1], [(-9) % n, 1], n)
    g = poly_trim(poly_gcd(p1, p2, n))
    assert len(g) == 2
    inv = modinv(g[-1], n)
    root = (-g[0] * inv) % n
    assert root == 5


# ---------------------------------------------------------------- Franklin-Reiter attack

def test_franklin_reiter_recovers_message():
    case = gen_franklin_reiter_case(bits=512, e=3, rng=random.Random(1))
    res = franklin_reiter(_params(case))
    t = case["truth"]
    assert res is not None
    assert res.plaintext == t["m1"]
    assert str(t["m2"]) in res.reasoning


def test_franklin_reiter_requires_second_ciphertext():
    case = gen_franklin_reiter_case(bits=512, e=3, rng=random.Random(2))
    params = {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}
    assert franklin_reiter(params) is None


def test_franklin_reiter_fails_on_unrelated_messages():
    k = keygen(512, e=3, rng=random.Random(3))
    c1 = pow(12345, k.e, k.n)
    c2 = pow(999999999999, k.e, k.n)  # NOT related to m1 by the claimed a, b
    params = {"n": k.n, "e": k.e, "c": c1, "extras": {"c2": c2, "a": 1, "b": 7}}
    assert franklin_reiter(params) is None


def test_franklin_reiter_ignored_for_large_e():
    case = gen_franklin_reiter_case(bits=512, e=3, rng=random.Random(4))
    params = {"n": case["n"], "e": 65537, "c": case["c"], "extras": case["extras"]}
    assert franklin_reiter(params) is None


def test_franklin_reiter_score_requires_relation():
    case = gen_franklin_reiter_case(bits=512, e=3, rng=random.Random(5))
    attack = FranklinReiter()
    with_relation = _params(case)
    without_relation = {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}
    assert attack.score(with_relation) > attack.score(without_relation)