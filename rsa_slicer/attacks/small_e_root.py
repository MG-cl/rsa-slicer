"""Small-e root attack: if m**e < n, c = m**e exactly (no modular wraparound),
so m is just the integer e-th root of c."""

from rsa_slicer.attacks.base import Attack, Result, is_single_key
from rsa_slicer.core.numtheory import iroot


def small_e_root(params: dict) -> Result | None:
    if not is_single_key(params):
        return None
    n, e, c = params["n"], params["e"], params.get("c")
    if e > 31 or not isinstance(c, int) or c is None:
        return None          # only worth trying for genuinely small e
    m = iroot(c, e)
    if m**e == c:
        return Result(
            plaintext=m,
            reasoning=f"e = {e} is small and m**e < n, so c has an exact "
                      f"integer {e}-th root: no modular reduction occurred",
        )
    return None


class SmallERoot(Attack):
    name = "small_e_root"

    def score(self, params: dict) -> float:
        if not is_single_key(params) or not isinstance(params.get("c"), int):
            return 0.0
        e = params["e"]
        if e > 31:
            return 0.0
        # cheap tell: does the exact integer root round-trip?
        m = iroot(params["c"], e)
        return 1.0 if m**e == params["c"] else 0.05

    def run(self, params: dict) -> Result | None:
        return small_e_root(params)