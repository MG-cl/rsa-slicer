"""Franklin-Reiter related-message attack.

Two messages m1, m2 related by a known affine relation (m2 = a*m1 + b)
and encrypted under the same small e let us compute the polynomial gcd
of x^e - c1 and (a*x + b)^e - c2 over Z_n[x]. That gcd is (x - m1) up
to a scalar, which reveals m1 directly -- no factoring of n required.
"""

from rsa_slicer.attacks.base import Attack, Result, is_single_key, result_from_factors
from rsa_slicer.core.numtheory import egcd, modinv, pow_mod


class NonInvertibleLeadCoeff(Exception):
    """A polynomial division needed modinv(lead, n) but gcd(lead, n) != 1.

    That gcd is actually a nontrivial factor of n -- good news, not a bug.
    """

    def __init__(self, factor: int):
        self.factor = factor
        super().__init__(f"leading coefficient shares a factor with n: {factor}")


def poly_trim(p: list[int]) -> list[int]:
    """Drop trailing zero high-degree coefficients, keeping at least [0]."""
    p = list(p)
    while len(p) > 1 and p[-1] == 0:
        p.pop()
    return p


def poly_sub(a: list[int], b: list[int], n: int) -> list[int]:
    length = max(len(a), len(b))
    out = [0] * length
    for i in range(length):
        av = a[i] if i < len(a) else 0
        bv = b[i] if i < len(b) else 0
        out[i] = (av - bv) % n
    return poly_trim(out)


def poly_mul(a: list[int], b: list[int], n: int) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, av in enumerate(a):
        if av == 0:
            continue
        for j, bv in enumerate(b):
            out[i + j] = (out[i + j] + av * bv) % n
    return poly_trim(out)


def poly_pow(base: list[int], exp: int, n: int) -> list[int]:
    result = [1]
    b = list(base)
    while exp > 0:
        if exp & 1:
            result = poly_mul(result, b, n)
        b = poly_mul(b, b, n)
        exp >>= 1
    return result


def poly_divmod(a: list[int], b: list[int], n: int) -> tuple[list[int], list[int]]:
    """Return (q, r) with a = q*b + r (mod n), deg(r) < deg(b).

    Raises NonInvertibleLeadCoeff if b's leading coefficient isn't
    invertible mod n -- which means a factor of n was found by accident.
    """
    a = poly_trim(a)
    b = poly_trim(b)
    if b == [0]:
        raise ZeroDivisionError("division by the zero polynomial")

    lead_b = b[-1]
    g, inv_lead, _ = egcd(lead_b % n, n)
    if g != 1:
        raise NonInvertibleLeadCoeff(g)
    inv_lead %= n

    rem = list(a)
    deg_b = len(b) - 1
    quotient = [0] * max(len(a) - deg_b, 1)

    while len(rem) - 1 >= deg_b and rem != [0]:
        deg_r = len(rem) - 1
        coeff = (rem[-1] * inv_lead) % n
        shift = deg_r - deg_b
        if shift < len(quotient):
            quotient[shift] = coeff
        term = [0] * shift + [(coeff * bc) % n for bc in b]
        rem = poly_sub(rem, term, n)

    return poly_trim(quotient), poly_trim(rem)


def poly_gcd(a: list[int], b: list[int], n: int) -> list[int]:
    a, b = poly_trim(a), poly_trim(b)
    while b != [0]:
        _, r = poly_divmod(a, b, n)
        a, b = b, poly_trim(r)
    return a


def _is_linear(p: list[int]) -> bool:
    return len(poly_trim(p)) == 2


def franklin_reiter(params: dict) -> Result | None:
    if not is_single_key(params):
        return None
    extras = params.get("extras", {})
    c2 = extras.get("c2")
    b_rel = extras.get("b")
    if c2 is None or b_rel is None:
        return None  # need a second ciphertext and the known affine relation

    a_rel = extras.get("a", 1)
    n, e = params["n"], params["e"]
    c1 = params.get("c")
    if c1 is None or e > 31:  # polynomial ops get expensive for large e
        return None

    g1 = [(-c1) % n] + [0] * (e - 1) + [1]  # x^e - c1
    lin = [b_rel % n, a_rel % n]            # a*x + b
    g2 = poly_pow(lin, e, n)
    g2[0] = (g2[0] - c2) % n                # (a*x+b)^e - c2

    try:
        g = poly_gcd(g1, g2, n)
    except NonInvertibleLeadCoeff as exc:
        p = exc.factor
        return result_from_factors(
            params, p, n // p,
            "Franklin-Reiter polynomial gcd hit a non-invertible leading "
            "coefficient, which is itself a nontrivial factor of n",
        )

    if not _is_linear(g):
        return None  # gcd didn't collapse to (x - m1): messages weren't related this way

    lead = g[-1]
    try:
        inv_lead = modinv(lead, n)
    except ValueError:
        return None
    m1 = (-g[0] * inv_lead) % n

    if pow_mod(m1, e, n) != c1:
        return None

    m2 = (a_rel * m1 + b_rel) % n
    return Result(
        plaintext=m1,
        reasoning=f"m2 = {a_rel}*m1 + {b_rel} (mod n) and both were encrypted "
                  f"with e = {e}; gcd(x^e - c1, (a*x+b)^e - c2) collapsed to "
                  f"(x - m1), giving m1 directly (m2 = {m2})",
    )


class FranklinReiter(Attack):
    name = "franklin_reiter"

    def score(self, params: dict) -> float:
        if not is_single_key(params):
            return 0.0
        extras = params.get("extras", {})
        has_relation = extras.get("c2") is not None and extras.get("b") is not None
        return 0.85 if has_relation and params["e"] <= 31 else 0.0

    def run(self, params: dict) -> Result | None:
        return franklin_reiter(params)