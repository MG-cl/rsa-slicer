"""Factor n from a known private exponent d.

e*d - 1 = k*phi(n) for some integer k. Since phi(n) is even, write
e*d - 1 = 2^s * t with t odd. For most random g, repeatedly squaring
g^t mod n hits a non-trivial square root of 1 (something other than
+-1), and gcd(that value - 1, n) splits n.
"""

import random as _random

from rsa_slicer import config
from rsa_slicer.attacks.base import Attack, Result, is_single_key, result_from_factors
from rsa_slicer.core.numtheory import egcd, pow_mod


def factor_from_d(params: dict, rng=None) -> Result | None:
    if not is_single_key(params):
        return None
    extras = params.get("extras", {})
    d = extras.get("d")
    if not isinstance(d, int):
        return None

    n, e = params["n"], params["e"]
    k_phi = e * d - 1
    if k_phi <= 0 or k_phi % 2:
        return None  # e*d - 1 must be even (phi(n) is even for n = p*q)

    t, s = k_phi, 0
    while t % 2 == 0:
        t //= 2
        s += 1

    rng = rng or _random.SystemRandom()
    for _ in range(config.FACTOR_FROM_D_TRIES):
        g = rng.randrange(2, n - 1)
        gcd_g, _, _ = egcd(g, n)
        if gcd_g > 1:
            return result_from_factors(
                params, gcd_g, n // gcd_g,
                "gcd(random base, n) > 1 on the first try: n shares a factor with g",
            )
        x = pow_mod(g, t, n)
        for _ in range(s):
            y = pow_mod(x, 2, n)
            if y == 1 and x != 1 and x != n - 1:
                p = egcd(x - 1, n)[0]
                return result_from_factors(
                    params, p, n // p,
                    "found a nontrivial square root of 1 mod n while reducing "
                    "e*d - 1 = 2^s * t; gcd(root - 1, n) split n",
                )
            x = y
    return None


class FactorFromD(Attack):
    name = "factor_from_d"

    def score(self, params: dict) -> float:
        if not is_single_key(params):
            return 0.0
        d = params.get("extras", {}).get("d")
        return 0.95 if isinstance(d, int) else 0.0

    def run(self, params: dict) -> Result | None:
        return factor_from_d(params)