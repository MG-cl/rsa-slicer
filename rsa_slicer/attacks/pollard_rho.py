"""Pollard's rho: finds a factor in about sqrt(p) steps, so only small factors."""

import math
import random
import time

from rsa_slicer import config
from rsa_slicer.attacks.base import Attack, Result, is_single_key, result_from_factors
from rsa_slicer.core.numtheory import is_probable_prime


def rho_factor(
    n: int,
    max_steps: int = 200_000,
    timeout_s: float = 2.0,
    batch_size: int = 64,
    seed: int = 42,
) -> tuple[int, int] | None:
    """Attempt to factor n using Floyd's Pollard rho with batched GCD."""
    if n <= 3:
        return None
    if n % 2 == 0:
        return 2, n // 2

    start = time.monotonic()
    rng = random.Random(seed)

    for _attempt in range(5):
        if time.monotonic() - start > timeout_s:
            break
        c = rng.randrange(1, n - 1)
        x = rng.randrange(0, n)
        y = x
        prod = 1
        steps = 0

        while steps < max_steps:
            if (steps & 255) == 0 and (time.monotonic() - start > timeout_s):
                return None

            for _ in range(batch_size):
                if steps >= max_steps:
                    break
                x = (x * x + c) % n
                y = (y * y + c) % n
                y = (y * y + c) % n
                diff = abs(x - y)
                if diff > 0:
                    prod = (prod * diff) % n
                steps += 1

            g = math.gcd(prod, n)
            if 1 < g < n:
                return g, n // g
            if g == n:
                # Back off to step-by-step check if product wrapped to a multiple of n
                break
            prod = 1

        # Step-by-step fallback if batched product hit n or batch ended early
        x_fb = rng.randrange(0, n)
        y_fb = x_fb
        for _ in range(min(max_steps, 5_000)):
            x_fb = (x_fb * x_fb + c) % n
            y_fb = (y_fb * y_fb + c) % n
            y_fb = (y_fb * y_fb + c) % n
            g = math.gcd(abs(x_fb - y_fb), n)
            if 1 < g < n:
                return g, n // g

    return None


def pollard_rho(params: dict, max_steps: int = 200_000, timeout_s: float = 2.0) -> Result | None:
    """Wrapper: params dict in, verified Result out."""
    if not is_single_key(params):
        return None
    n = params["n"]
    if n < 4 or is_probable_prime(n):
        return None
    found = rho_factor(n, max_steps=max_steps, timeout_s=timeout_s)
    if found is None:
        return None
    return result_from_factors(
        params, found[0], found[1],
        "Pollard rho: two iterates collided modulo a prime factor, "
        "so gcd(x - y, n) split n",
    )


class PollardRho(Attack):
    name = "pollard_rho"

    def score(self, params: dict) -> float:
        if not is_single_key(params):
            return 0.0
        return 0.8 if params["n"].bit_length() <= config.RHO_SCORE_MAX_BITS else 0.05

    def run(self, params: dict) -> Result | None:
        return pollard_rho(params)