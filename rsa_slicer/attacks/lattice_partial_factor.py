"""Recover an RSA factor when its high bits are known."""

from math import gcd

from rsa_slicer.attacks._coppersmith import small_roots
from rsa_slicer.attacks.base import Attack, is_single_key, result_from_factors


class CoppersmithPartialFactor(Attack):
    name = "coppersmith_partial_factor"

    def score(self, params: dict) -> float:
        if not is_single_key(params):
            return 0.0

        extras = params.get("extras", {})
        n = params.get("n")
        p_high = extras.get("p_high")
        unknown_bits = extras.get("unknown_bits")
        m = extras.get("lattice_m", 4)

        if not all(isinstance(v, int) for v in (n, p_high, unknown_bits, m)):
            return 0.0
        if n <= 1 or p_high <= 0 or unknown_bits <= 0 or not 1 <= m <= 8:
            return 0.0
        if (1 << (4 * unknown_bits)) >= n:
            return 0.0

        try:
            import fpylll  # noqa: F401
            import sympy  # noqa: F401
        except ImportError:
            return 0.0

        return 0.75

    def run(self, params: dict):
        if self.score(params) == 0:
            return None

        n = params["n"]
        extras = params["extras"]
        p_high = extras["p_high"]
        unknown_bits = extras["unknown_bits"]
        m = extras.get("lattice_m", 4)
        bound = 1 << unknown_bits

        # p = p_high * 2^unknown_bits + x, with small unknown x.
        roots = small_roots(
            [p_high * bound, 1],
            n,
            bound,
            beta=0.5,
            m=m,
        )

        for root in roots:
            factor = gcd(p_high * bound + root, n)
            if 1 < factor < n:
                return result_from_factors(
                    params,
                    factor,
                    n // factor,
                    (
                        "Coppersmith/LLL recovered a factor from its known "
                        f"high bits ({unknown_bits} unknown low bits)."
                    ),
                )

        return None
