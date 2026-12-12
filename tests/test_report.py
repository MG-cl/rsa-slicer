import random

from rsa_slicer.core.weakkeys import gen_fermat_key, gen_small_factor_key
from rsa_slicer.report import format_report
from rsa_slicer.triage import diagnose


def _params(case):
    return {"n": case["n"], "e": case["e"], "c": case["c"], "extras": {}}


def test_report_shows_winner_and_secret():
    case = gen_small_factor_key(bits=128, small_bits=16, rng=random.Random(1))
    report = diagnose(_params(case))
    text = format_report(report)
    t = case["truth"]
    assert "trial_division" in text
    assert hex(t["p"]) in text or hex(t["q"]) in text
    assert hex(t["m"]) in text
    assert str(t["m"]) in text


def test_report_includes_reasoning():
    case = gen_fermat_key(bits=256, rng=random.Random(2))
    report = diagnose(_params(case))
    text = format_report(report)
    assert report.result.reasoning in text


def test_report_shows_failure_message_when_no_winner():
    from rsa_slicer.attacks.fermat import Fermat
    from rsa_slicer.attacks.trial_division import TrialDivision
    from rsa_slicer.core.rsa import keygen

    k = keygen(256, rng=random.Random(3))
    params = {"n": k.n, "e": k.e, "c": None, "extras": {}}
    report = diagnose(params, attacks=(TrialDivision(), Fermat()), timeout_s=1.0)
    text = format_report(report)
    assert "no attack succeeded" in text.lower()


def test_report_attempt_table_shown_on_failure():
    from rsa_slicer.attacks.fermat import Fermat
    from rsa_slicer.attacks.trial_division import TrialDivision
    from rsa_slicer.core.rsa import keygen

    k = keygen(256, rng=random.Random(4))
    params = {"n": k.n, "e": k.e, "c": None, "extras": {}}
    report = diagnose(params, attacks=(TrialDivision(), Fermat()), timeout_s=1.0)
    text = format_report(report)
    assert "trial_division" in text
    assert "fermat" in text


def test_report_attempt_table_hidden_on_success_unless_verbose():
    case = gen_small_factor_key(bits=128, small_bits=16, rng=random.Random(5))
    report = diagnose(_params(case))
    quiet = format_report(report, verbose=False)
    loud = format_report(report, verbose=True)
    assert "score" not in quiet        # the table header only shows up verbose
    assert "score" in loud