"""Trial division: find a small prime factor of n."""

from rsa_slicer import config
from rsa_slicer.attacks.base import Attack, Result, is_single_key, result_from_factors
from rsa_slicer.core.numtheory import egcd


def _small_primes(limit: int) -> list[int]:
    flags = [True] * (limit + 1)
    flags[0:2] = [False, False]
    for i in range(2, int(limit**0.5) + 1):
        if flags[i]:
            for j in range(i * i, limit + 1, i):
                flags[j] = False
    return [i for i, ok in enumerate(flags) if ok]


_PROBE = 1
for _p in _small_primes(config.SMALL_PRIME_LIMIT):
    _PROBE *= _p


class TrialDivision(Attack):
    name = "trial_division"

    def score(self, params: dict) -> float:
        if not is_single_key(params):
            return 0.0
        # one gcd against the product of small primes: instant tell
        return 1.0 if egcd(params["n"], _PROBE)[0] > 1 else 0.05

    def run(self, params: dict, limit: int | None = None) -> Result | None:
        if not is_single_key(params):
            return None
        n = params["n"]
        limit = limit or config.TRIAL_DIVISION_LIMIT
        if n < 4:
            return None
        divisor, tried = 2, 0
        while divisor <= limit and divisor * divisor <= n:
            tried += 1
            if n % divisor == 0:
                return result_from_factors(
                    params, divisor, n // divisor,
                    f"n has a small factor: {divisor} divides n "
                    f"(found after {tried} trial divisions)",
                )
            divisor += 1 if divisor == 2 else 2
        return None