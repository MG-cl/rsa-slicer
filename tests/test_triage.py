import random

from rsa_slicer.attacks.fermat import Fermat
from rsa_slicer.attacks.trial_division import TrialDivision
from rsa_slicer.core.rsa import keygen
from rsa_slicer.core.weakkeys import gen_fermat_key, gen_small_factor_key
from rsa_slicer.triage import ALL_ATTACKS, diagnose, score_attacks


def _params(case):
    return {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}


def _strong(bits=256, seed=1):
    k = keygen(bits, rng=random.Random(seed))
    return {"n": k.n, "e": k.e, "c": None, "extras": {}}


def test_score_attacks_sorted_descending():
    case = gen_small_factor_key(bits=128, small_bits=16, rng=random.Random(1))
    ranked = score_attacks(_params(case))
    scores = [s for _, s in ranked]
    assert scores == sorted(scores, reverse=True)
    assert len(ranked) == len(ALL_ATTACKS)


def test_diagnose_breaks_small_factor_key():
    case = gen_small_factor_key(bits=128, small_bits=16, rng=random.Random(2))
    report = diagnose(_params(case))
    assert report.winner == "trial_division"
    assert report.result is not None
    assert {report.result.p, report.result.q} == {case["truth"]["p"], case["truth"]["q"]}
    assert report.result.plaintext == case["truth"]["m"]


def test_diagnose_breaks_fermat_key():
    case = gen_fermat_key(bits=256, rng=random.Random(3))
    report = diagnose(_params(case))
    assert report.winner is not None
    assert {report.result.p, report.result.q} == {case["truth"]["p"], case["truth"]["q"]}


def test_diagnose_reports_attempts_in_score_order():
    case = gen_small_factor_key(bits=128, small_bits=16, rng=random.Random(4))
    report = diagnose(_params(case))
    scores_tried = [entry["score"] for entry in report.tried]
    assert scores_tried == sorted(scores_tried, reverse=True)
    assert report.tried[-1]["name"] == report.winner  # stops right after success


def test_diagnose_no_winner_on_strong_key():
    params = _strong(256, seed=5)
    report = diagnose(params, attacks=(TrialDivision(), Fermat()), timeout_s=1.0)
    assert report.winner is None
    assert report.result is None
    assert all(e["outcome"] in ("no result", "skipped (score too low)") for e in report.tried)


def test_diagnose_respects_timeout():
    # Fermat with no convergence at all; make sure the timeout actually fires
    # rather than hanging the test suite.
    params = _strong(256, seed=6)
    report = diagnose(params, attacks=(Fermat(),), timeout_s=0.01)
    assert report.winner is None
    assert report.tried[0]["outcome"] in ("timed out", "no result")


def test_diagnose_skips_low_score_attacks():
    params = _strong(256, seed=7)  # unbreakable: every attack scores well below 0.99
    report = diagnose(params, min_score=0.99)
    assert report.winner is None
    skipped = [e for e in report.tried if e["outcome"] == "skipped (score too low)"]
    assert len(skipped) >= 1