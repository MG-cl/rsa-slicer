import random

from rsa_slicer.attacks.common_modulus import CommonModulus, common_modulus
from rsa_slicer.attacks.factor_from_d import FactorFromD, factor_from_d
from rsa_slicer.attacks.hastad import Hastad, hastad
from rsa_slicer.attacks.small_e_root import SmallERoot, small_e_root
from rsa_slicer.attacks.wiener import Wiener, wiener
from rsa_slicer.core.rsa import keygen
from rsa_slicer.core.weakkeys import (
    gen_common_modulus_case,
    gen_hastad_case,
    gen_small_e_key,
    gen_wiener_key,
)


def _params(case):
    return {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}


# ---------------------------------------------------------------- small-e root

def test_small_e_root_recovers_message():
    case = gen_small_e_key(bits=256, e=3, rng=random.Random(1))
    res = small_e_root(_params(case))
    assert res is not None
    assert res.plaintext == case["truth"]["m"]
    assert "integer" in res.reasoning


def test_small_e_root_fails_when_message_wraps():
    k = keygen(256, e=3, rng=random.Random(2))
    big_m = k.n - 1  # certainly wraps: big_m**3 >> n
    c = pow(big_m, k.e, k.n)
    params = {"n": k.n, "e": k.e, "c": c, "extras": {}}
    assert small_e_root(params) is None


def test_small_e_root_ignored_for_large_e():
    k = keygen(256, e=65537, rng=random.Random(3))
    c = pow(12345, k.e, k.n)
    params = {"n": k.n, "e": k.e, "c": c, "extras": {}}
    assert small_e_root(params) is None


def test_small_e_root_score_ranks_weak_above_strong():
    weak = _params(gen_small_e_key(bits=256, e=3, rng=random.Random(4)))
    k = keygen(256, e=3, rng=random.Random(5))
    strong = {"n": k.n, "e": k.e, "c": pow(k.n - 1, k.e, k.n), "extras": {}}
    attack = SmallERoot()
    assert attack.score(weak) > attack.score(strong)


def test_small_e_root_requires_ciphertext():
    assert small_e_root({"n": 3233, "e": 3, "c": None, "extras": {}}) is None


# ---------------------------------------------------------------- Hastad broadcast

def test_hastad_recovers_message():
    case = gen_hastad_case(bits=256, e=3, rng=random.Random(10))
    params = {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}
    res = hastad(params)
    assert res is not None
    assert res.plaintext == case["truth"]["m"]
    assert "CRT" in res.reasoning


def test_hastad_fails_with_too_few_keys():
    case = gen_hastad_case(bits=256, e=3, rng=random.Random(11))
    params = {"n": case["n"][:2], "e": case["e"], "c": case["c"][:2], "extras": {}}
    assert hastad(params) is None


def test_hastad_ignored_for_single_key():
    params = {"n": 3233, "e": 3, "c": 2790, "extras": {}}
    assert hastad(params) is None


def test_hastad_ignored_for_large_e():
    case = gen_hastad_case(bits=256, e=3, rng=random.Random(12))
    params = {"n": case["n"], "e": 65537, "c": case["c"], "extras": {}}
    assert hastad(params) is None


def test_hastad_score_requires_enough_keys():
    case = gen_hastad_case(bits=256, e=3, rng=random.Random(13))
    attack = Hastad()
    full = {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}
    short = {"n": case["n"][:2], "e": case["e"], "c": case["c"][:2], "extras": {}}
    assert attack.score(full) > attack.score(short)


# ---------------------------------------------------------------- common modulus

def test_common_modulus_recovers_message():
    case = gen_common_modulus_case(bits=256, rng=random.Random(20))
    params = {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}
    res = common_modulus(params)
    assert res is not None
    assert res.plaintext == case["truth"]["m"]
    assert "Bezout" in res.reasoning


def test_common_modulus_rejects_non_coprime_exponents():
    case = gen_common_modulus_case(bits=256, rng=random.Random(21))
    params = {"n": case["n"], "e": [4, 6], "c": case["c"], "extras": {}}
    assert common_modulus(params) is None


def test_common_modulus_ignored_for_single_key():
    params = {"n": 3233, "e": 17, "c": 2790, "extras": {}}
    assert common_modulus(params) is None


def test_common_modulus_ignored_when_moduli_differ():
    case = gen_common_modulus_case(bits=256, rng=random.Random(22))
    params = {"n": [case["n"], case["n"] + 2], "e": case["e"], "c": case["c"], "extras": {}}
    assert common_modulus(params) is None


def test_common_modulus_score_requires_coprime_exponents():
    case = gen_common_modulus_case(bits=256, rng=random.Random(23))
    attack = CommonModulus()
    coprime = {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}
    non_coprime = {"n": case["n"], "e": [4, 6], "c": case["c"], "extras": {}}
    assert attack.score(coprime) > attack.score(non_coprime)


# ---------------------------------------------------------------- Wiener

def test_wiener_recovers_private_key():
    case = gen_wiener_key(bits=512, rng=random.Random(30))
    params = {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}
    res = wiener(params)
    t = case["truth"]
    assert res is not None
    assert {res.p, res.q} == {t["p"], t["q"]}
    assert res.d == t["d"]
    assert res.plaintext == t["m"]
    assert "convergent" in res.reasoning


def test_wiener_fails_on_strong_key():
    k = keygen(512, rng=random.Random(31))  # normal-size d: not vulnerable
    params = {"n": k.n, "e": k.e, "c": None, "extras": {}}
    assert wiener(params) is None


def test_wiener_ignored_for_multi_key():
    case = gen_wiener_key(bits=512, rng=random.Random(32))
    params = {"n": [case["n"], case["n"]], "e": case["e"], "c": None, "extras": {}}
    assert wiener(params) is None


def test_wiener_score_prefers_huge_e():
    case = gen_wiener_key(bits=512, rng=random.Random(33))
    attack = Wiener()
    weak = {"n": case["n"], "e": case["e"], "c": None, "extras": {}}
    strong = {"n": case["n"], "e": 65537, "c": None, "extras": {}}
    assert attack.score(weak) > attack.score(strong)


# ---------------------------------------------------------------- factor from d

def test_factor_from_d_recovers_factors():
    k = keygen(512, rng=random.Random(40))
    params = {"n": k.n, "e": k.e, "c": None, "extras": {"d": k.d}}
    res = factor_from_d(params, rng=random.Random(41))
    assert res is not None
    assert {res.p, res.q} == {k.p, k.q}
    assert res.d == k.d


def test_factor_from_d_recovers_plaintext_too():
    k = keygen(512, rng=random.Random(42))
    m = 123456789
    c = pow(m, k.e, k.n)
    params = {"n": k.n, "e": k.e, "c": c, "extras": {"d": k.d}}
    res = factor_from_d(params, rng=random.Random(43))
    assert res.plaintext == m


def test_factor_from_d_requires_d_in_extras():
    k = keygen(256, rng=random.Random(44))
    params = {"n": k.n, "e": k.e, "c": None, "extras": {}}
    assert factor_from_d(params) is None


def test_factor_from_d_ignored_for_multi_key():
    k = keygen(256, rng=random.Random(45))
    params = {"n": [k.n, k.n], "e": k.e, "c": None, "extras": {"d": k.d}}
    assert factor_from_d(params) is None


def test_factor_from_d_score_requires_d():
    k = keygen(256, rng=random.Random(46))
    attack = FactorFromD()
    with_d = {"n": k.n, "e": k.e, "c": None, "extras": {"d": k.d}}
    without_d = {"n": k.n, "e": k.e, "c": None, "extras": {}}
    assert attack.score(with_d) > attack.score(without_d)