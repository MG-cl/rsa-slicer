import random

from rsa_slicer.attacks.hastad import Hastad, hastad
from rsa_slicer.attacks.small_e_root import SmallERoot, small_e_root
from rsa_slicer.core.rsa import keygen
from rsa_slicer.core.weakkeys import gen_hastad_case, gen_small_e_key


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