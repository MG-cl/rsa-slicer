"""Wiener's attack: if d < n**0.25 / 3, then k/d is a convergent of the
continued fraction of e/n, which lets us recover d, p, and q."""

from rsa_slicer.attacks.base import Attack, Result, is_single_key, result_from_factors
from rsa_slicer.core.numtheory import isqrt


def _convergents(num: int, den: int):
    """Yield (k, d) convergents of the continued fraction expansion of num/den."""
    h2, h1 = 0, 1
    k2, k1 = 1, 0
    while den:
        q = num // den
        num, den = den, num - q * den
        h2, h1 = h1, q * h1 + h2
        k2, k1 = k1, q * k1 + k2
        yield h1, k1


def wiener(params: dict) -> Result | None:
    if not is_single_key(params):
        return None
    n, e = params["n"], params["e"]
    if n < 17:
        return None

    for k, d in _convergents(e, n):
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1                 # s = p + q
        disc = s * s - 4 * n            # disc = (p - q)**2
        if disc < 0:
            continue
        r = isqrt(disc)
        if r * r != disc:
            continue
        p, q = (s + r) // 2, (s - r) // 2
        res = result_from_factors(
            params, p, q,
            f"d is small enough that k/d = {k}/{d} is a continued-fraction "
            f"convergent of e/n; recovering phi(n) then factored n",
        )
        if res is not None and res.d == d:
            return res
    return None


class Wiener(Attack):
    name = "wiener"

    def score(self, params: dict) -> float:
        if not is_single_key(params):
            return 0.0
        n, e = params["n"], params["e"]
        # no cheap tell for "d is small" without doing the real work,
        # but a huge e (comparable to n) is at least consistent with it
        return 0.5 if e > n // 4 else 0.05

    def run(self, params: dict) -> Result | None:
        return wiener(params)