import random

from rsa_slicer.attacks.batch_gcd import batch_gcd
from rsa_slicer.attacks.fermat import Fermat
from rsa_slicer.attacks.pollard_pm1 import pollard_pm1
from rsa_slicer.attacks.pollard_rho import pollard_rho
from rsa_slicer.attacks.trial_division import TrialDivision
from rsa_slicer.core.rsa import keygen
from rsa_slicer.core.weakkeys import (
    gen_fermat_key,
    gen_pm1_key,
    gen_small_factor_key,
)


def _params(case):
    return {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}


def _strong(bits=256, seed=1):
    k = keygen(bits, rng=random.Random(seed))
    return {"n": k.n, "e": k.e, "c": None, "extras": {}}


# ---------------------------------------------------------------- trial division

def test_trial_division_breaks_small_factor():
    case = gen_small_factor_key(bits=128, small_bits=16, rng=random.Random(1))
    res = TrialDivision().run(_params(case))
    t = case["truth"]
    assert res is not None
    assert res.p * res.q == case["n"]
    assert {res.p, res.q} == {t["p"], t["q"]}
    assert res.d == t["d"]
    assert res.plaintext == t["m"]
    assert "small factor" in res.reasoning


def test_trial_division_fails_on_strong_key():
    assert TrialDivision().run(_strong(128), limit=10_000) is None


def test_trial_division_score_ranks_weak_above_strong():
    weak = _params(gen_small_factor_key(rng=random.Random(2)))
    attack = TrialDivision()
    assert attack.score(weak) > attack.score(_strong())


# ---------------------------------------------------------------- Fermat

def test_fermat_breaks_close_primes():
    case = gen_fermat_key(bits=256, rng=random.Random(3))
    res = Fermat().run(_params(case))
    t = case["truth"]
    assert res is not None
    assert {res.p, res.q} == {t["p"], t["q"]}
    assert res.d == t["d"]
    assert res.plaintext == t["m"]
    assert "Fermat converged" in res.reasoning


def test_fermat_fails_on_strong_key():
    assert Fermat().run(_strong(256), max_iter=1000) is None


def test_fermat_score_ranks_weak_above_strong():
    weak = _params(gen_fermat_key(bits=256, rng=random.Random(4)))
    attack = Fermat()
    assert attack.score(weak) > attack.score(_strong())


def test_fermat_handles_small_and_even_inputs():
    attack = Fermat()
    assert attack.run({"n": 5959, "e": 17, "c": None, "extras": {}}).p == 59  # 59 * 101
    assert attack.run({"n": 100, "e": 3, "c": None, "extras": {}}) is None  # even
    assert attack.run({"n": 101, "e": 3, "c": None, "extras": {}}) is None  # prime


def test_multi_key_params_are_not_scored():
    multi = {"n": [15, 21], "e": 3, "c": None, "extras": {}}
    assert TrialDivision().score(multi) == 0.0
    assert Fermat().score(multi) == 0.0


# ---------------------------------------------------------------- Pollard p-1

def test_pollard_pm1_breaks_smooth_factor():
    case = gen_pm1_key(bits=256, rng=random.Random(5))
    t = case["truth"]
    res = pollard_pm1(_params(case))
    assert res is not None
    assert res.p * res.q == case["n"]
    assert {res.p, res.q} == {t["p"], t["q"]}


def test_pollard_pm1_fails_on_strong_key():
    assert pollard_pm1(_strong(256, seed=6)) is None


# ---------------------------------------------------------------- Pollard rho

def test_pollard_rho_breaks_composite():
    k = keygen(64, rng=random.Random(9))  # 32-bit primes: ~65k steps
    params = {"n": k.n, "e": k.e, "c": None, "extras": {}}
    res = pollard_rho(params)
    assert res is not None
    assert res.p * res.q == k.n
    assert {res.p, res.q} == {k.p, k.q}


def test_pollard_rho_respects_tight_step_budget():
    strong = _strong(256, seed=10)
    assert pollard_rho(strong, max_steps=5_000) is None


# ---------------------------------------------------------------- batch GCD

def test_batch_gcd_finds_shared_prime_across_keys():
    shared_p = 104729
    k0 = keygen(128, rng=random.Random(12))
    k1 = keygen(128, rng=random.Random(13))
    n0 = shared_p * k0.q
    n1 = shared_p * k1.q
    n2 = _strong(128, seed=14)["n"]

    params = {"n": [n0, n1, n2], "e": 65537, "c": None, "extras": {}}
    res = batch_gcd(params)
    assert res is not None
    assert res.p == shared_p or res.q == shared_p


def test_batch_gcd_no_shared_factors_returns_none():
    n0 = _strong(128, seed=15)["n"]
    n1 = _strong(128, seed=16)["n"]
    params = {"n": [n0, n1], "e": 65537, "c": None, "extras": {}}
    assert batch_gcd(params) is None