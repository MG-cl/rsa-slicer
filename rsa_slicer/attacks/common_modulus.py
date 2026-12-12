"""Common modulus attack: one message sent under the same n with two
coprime exponents lets a single Bezout combination recover m directly."""

from rsa_slicer.attacks.base import Attack, Result
from rsa_slicer.core.numtheory import egcd, modinv, pow_mod


def _is_common_modulus_case(params: dict) -> bool:
    return (
        isinstance(params["n"], int)
        and isinstance(params["e"], list)
        and len(params["e"]) >= 2
        and isinstance(params.get("c"), list)
        and len(params["c"]) == len(params["e"])
    )


def _signed_pow_mod(c: int, k: int, n: int) -> int:
    """c**k mod n, where k may be negative (uses modinv for the negative case)."""
    if k >= 0:
        return pow_mod(c, k, n)
    return pow_mod(modinv(c, n), -k, n)


def common_modulus(params: dict) -> Result | None:
    if not _is_common_modulus_case(params):
        return None
    n = params["n"]
    e1, e2 = params["e"][0], params["e"][1]
    c1, c2 = params["c"][0], params["c"][1]

    g, a, b = egcd(e1, e2)
    if g != 1:
        return None  # exponents must be coprime for this to work

    try:
        m = (_signed_pow_mod(c1, a, n) * _signed_pow_mod(c2, b, n)) % n
    except ValueError:
        return None  # one of c1, c2 wasn't invertible mod n (shouldn't happen for valid RSA)

    return Result(
        plaintext=m,
        reasoning=f"same n, coprime exponents {e1} and {e2}: "
                  f"Bezout's identity e1*a + e2*b = 1 gives m = c1**a * c2**b mod n",
    )


class CommonModulus(Attack):
    name = "common_modulus"

    def score(self, params: dict) -> float:
        if not _is_common_modulus_case(params):
            return 0.0
        g, _, _ = egcd(params["e"][0], params["e"][1])
        return 0.9 if g == 1 else 0.0

    def run(self, params: dict) -> Result | None:
        return common_modulus(params)