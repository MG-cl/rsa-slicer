"""Pollard's p-1: finds a prime factor p when p - 1 is smooth."""

import math
import time

from rsa_slicer.attacks.base import Attack, Result, is_single_key, result_from_factors
from rsa_slicer.core.numtheory import pow_mod


def _small_primes(limit: int) -> list[int]:
    if limit < 2:
        return []
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for p in range(2, math.isqrt(limit) + 1):
        if sieve[p]:
            sieve[p * p : limit + 1 : p] = b"\x00" * (((limit - p * p) // p) + 1)
    return [i for i, flag in enumerate(sieve) if flag]


def pm1_factor(n: int, bound: int = 10_000, timeout_s: float = 2.0) -> tuple[int, int] | None:
    """Attempt to factor n using Pollard's p - 1 up to smoothness bound B."""
    if n <= 3 or n % 2 == 0:
        return (2, n // 2) if n > 2 and n % 2 == 0 else None

    start = time.monotonic()
    primes = _small_primes(bound)

    for base in (2, 3, 5, 7, 11, 13):
        if time.monotonic() - start > timeout_s:
            break
        g0 = math.gcd(base, n)
        if 1 < g0 < n:
            return g0, n // g0
        if g0 == n:
            continue

        a = base
        for p in primes:
            if time.monotonic() - start > timeout_s:
                return None
            pk = p
            while pk * p <= bound:
                pk *= p
            a = pow_mod(a, pk, n)

        d = math.gcd((a - 1) % n, n)
        if 1 < d < n:
            return d, n // d

    return None


def pollard_pm1(params: dict, bound: int = 10_000, timeout_s: float = 2.0) -> Result | None:
    """Wrapper: params dict in, verified Result out."""
    if not is_single_key(params):
        return None
    found = pm1_factor(params["n"], bound=bound, timeout_s=timeout_s)
    if found is None:
        return None
    return result_from_factors(
        params, found[0], found[1],
        f"p - 1 is smooth (all prime-power factors <= {bound}): "
        f"gcd(a^M - 1, n) revealed a factor",
    )


class PollardPM1(Attack):
    name = "pollard_p_minus_1"

    def score(self, params: dict) -> float:
        return 0.2 if is_single_key(params) else 0.0  # smoothness has no cheap tell

    def run(self, params: dict) -> Result | None:
        return pollard_pm1(params)