"""Common interface for every attack."""

from dataclasses import dataclass

from rsa_slicer.core.numtheory import modinv, pow_mod


@dataclass
class Result:
    """What an attack recovered. Unknown fields stay None."""

    p: int | None = None
    q: int | None = None
    d: int | None = None
    plaintext: int | None = None
    reasoning: str = ""


class Attack:
    """Base class. Subclasses set `name` and override score() and run().

    params: {"n": int | list[int], "e": int | list[int],
             "c": int | list[int] | None, "extras": dict}
    """

    name = "base"

    def score(self, params: dict) -> float:
        """Cheap heuristic in [0, 1]: how likely is this attack to work?

        Must be fast and must never raise on valid params.
        """
        raise NotImplementedError

    def run(self, params: dict) -> Result | None:
        """Try the attack. Return a Result on success, or None on failure."""
        raise NotImplementedError


def is_single_key(params: dict) -> bool:
    """True when params hold one modulus and one exponent (not multi-key)."""
    return isinstance(params["n"], int) and isinstance(params["e"], int)


def result_from_factors(params: dict, p: int, q: int, reasoning: str) -> Result | None:
    """Verify p * q == n, then derive d and (if c is present) the plaintext."""
    n, e, c = params["n"], params["e"], params.get("c")
    if p <= 1 or q <= 1 or p * q != n:
        return None
    p, q = min(p, q), max(p, q)
    try:
        d = modinv(e, (p - 1) * (q - 1))
    except ValueError:
        d = None                      # e not invertible mod phi: no private key
    plaintext = None
    if d is not None and isinstance(c, int) and 0 <= c < n:
        plaintext = pow_mod(c, d, n)
    return Result(p=p, q=q, d=d, plaintext=plaintext, reasoning=reasoning)