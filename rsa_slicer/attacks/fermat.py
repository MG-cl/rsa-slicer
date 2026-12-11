"""Fermat's factoring: works when p and q are close together."""

from rsa_slicer import config
from rsa_slicer.attacks.base import Attack, Result, is_single_key, result_from_factors
from rsa_slicer.core.numtheory import isqrt


def fermat_factor(n: int, max_iter: int) -> tuple[int, int, int] | None:
    """Search a with a*a - n a perfect square b*b. Returns (p, q, iterations)."""
    if n < 3 or n % 2 == 0:
        return None
    a = isqrt(n)
    if a * a < n:
        a += 1
    for step in range(1, max_iter + 1):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            return a - b, a + b, step
        a += 1
    return None


class Fermat(Attack):
    name = "fermat"

    def score(self, params: dict) -> float:
        if not is_single_key(params):
            return 0.0
        found = fermat_factor(params["n"], config.SCORE_PROBE_ITERATIONS)
        return 1.0 if found else 0.05

    def run(self, params: dict, max_iter: int | None = None) -> Result | None:
        if not is_single_key(params):
            return None
        found = fermat_factor(params["n"], max_iter or config.FERMAT_MAX_ITERATIONS)
        if found is None:
            return None
        p, q, steps = found
        return result_from_factors(
            params, p, q,
            f"|p - q| is small: Fermat converged in {steps} iterations",
        )