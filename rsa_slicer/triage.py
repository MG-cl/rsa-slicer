"""Auto-diagnosis engine: ranks attacks by score(), runs them with a timeout,
and reports which one broke the key and why."""

import time
from concurrent.futures import ProcessPoolExecutor, TimeoutError as FutureTimeoutError

from rsa_slicer import config
from rsa_slicer.attacks.base import Attack, Result
from rsa_slicer.attacks.batch_gcd import BatchGCD
from rsa_slicer.attacks.common_modulus import CommonModulus
from rsa_slicer.attacks.factor_from_d import FactorFromD
from rsa_slicer.attacks.fermat import Fermat
from rsa_slicer.attacks.hastad import Hastad
from rsa_slicer.attacks.lattice_partial_factor import CoppersmithPartialFactor
from rsa_slicer.attacks.lattice_stereotyped import CoppersmithStereotyped
from rsa_slicer.attacks.pollard_pm1 import PollardPM1
from rsa_slicer.attacks.pollard_rho import PollardRho
from rsa_slicer.attacks.small_e_root import SmallERoot
from rsa_slicer.attacks.trial_division import TrialDivision
from rsa_slicer.attacks.wiener import Wiener


ALL_ATTACKS: tuple[Attack, ...] = (
    TrialDivision(),
    Fermat(),
    PollardPM1(),
    PollardRho(),
    BatchGCD(),
    SmallERoot(),
    Hastad(),
    CommonModulus(),
    Wiener(),
    FactorFromD(),
    CoppersmithStereotyped(),
    CoppersmithPartialFactor(),
)


def score_attacks(params: dict, attacks=ALL_ATTACKS) -> list[tuple[str, float]]:
    """Return [(attack_name, score), ...] sorted descending by score."""
    scored = [(attack.name, attack.score(params)) for attack in attacks]
    return sorted(scored, key=lambda pair: pair[1], reverse=True)


def _run_one(attack: Attack, params: dict):
    """Top-level function so it can be pickled for a worker process."""
    return attack.run(params)


class TriageReport:
    def __init__(self):
        self.tried: list[dict] = []
        self.winner: str | None = None
        self.result: Result | None = None

    def add(self, name: str, score: float, elapsed_s: float, outcome: str) -> None:
        self.tried.append(
            {
                "name": name,
                "score": score,
                "elapsed_s": round(elapsed_s, 3),
                "outcome": outcome,
            }
        )


def diagnose(
    params: dict,
    attacks=ALL_ATTACKS,
    timeout_s: float = config.TRIAGE_TIMEOUT_S,
    min_score: float = config.TRIAGE_MIN_SCORE,
) -> TriageReport:
    """Score attacks, then run them in ranked order under a timeout.

    Stops at the first attack that returns a non-None Result.
    """
    report = TriageReport()
    ranked = score_attacks(params, attacks)
    by_name = {attack.name: attack for attack in attacks}

    for name, score in ranked:
        if score <= min_score:
            report.add(name, score, 0.0, "skipped (score too low)")
            continue

        attack = by_name[name]
        start = time.monotonic()

        try:
            with ProcessPoolExecutor(max_workers=1) as pool:
                future = pool.submit(_run_one, attack, params)
                result = future.result(timeout=timeout_s)
        except FutureTimeoutError:
            report.add(name, score, timeout_s, "timed out")
            continue
        except Exception as exc:
            report.add(name, score, time.monotonic() - start, f"error: {exc}")
            continue

        elapsed = time.monotonic() - start
        if result is None:
            report.add(name, score, elapsed, "no result")
            continue

        report.add(name, score, elapsed, "success")
        report.winner = name
        report.result = result
        return report

    return report
