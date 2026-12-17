"""Experimental Coppersmith attack for known-prefix RSA messages."""

from importlib.util import find_spec
from math import comb

from rsa_slicer.attacks.base import Attack, Result, is_single_key


def _mul(a: list[int], b: list[int]) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] += x * y
    return out


def _shift_scale(poly: list[int], shift: int, scale: int) -> list[int]:
    return [0] * shift + [scale * coefficient for coefficient in poly]


class CoppersmithStereotyped(Attack):
    """Recover m = (prefix << unknown_bits) + x for small x."""

    name = "coppersmith_stereotyped"

    @staticmethod
    def _inputs(params: dict):
        if not is_single_key(params):
            return None
        n, e, c = params.get("n"), params.get("e"), params.get("c")
        extras = params.get("extras", {})
        if not isinstance(extras, dict):
            return None
        prefix = extras.get("prefix")
        unknown_bytes = extras.get("unknown_bytes")
        lattice_m = extras.get("lattice_m", 4)
        if (
            not isinstance(n, int) or n <= 1
            or not isinstance(e, int) or not 2 <= e <= 5
            or not isinstance(c, int) or not 0 <= c < n
            or not isinstance(prefix, int) or prefix < 0
            or not isinstance(unknown_bytes, int) or not 1 <= unknown_bytes <= 512
            or not isinstance(lattice_m, int) or not 2 <= lattice_m <= 10
        ):
            return None
        return n, e, c, prefix, unknown_bytes, lattice_m

    def score(self, params: dict) -> float:
        values = self._inputs(params)
        if values is None or find_spec("fpylll") is None or find_spec("sympy") is None:
            return 0.0
        n, e, _, _, unknown_bytes, lattice_m = values
        x_bound = 1 << (8 * unknown_bytes)
        # Conservative finite-parameter bound for this lattice family.
        if x_bound ** (e * lattice_m - 1) >= n ** (lattice_m - 1):
            return 0.0
        return 0.75

    def run(self, params: dict) -> Result | None:
        values = self._inputs(params)
        if values is None:
            return None
        n, e, c, prefix, unknown_bytes, lattice_m = values

        try:
            from fpylll import IntegerMatrix, LLL
            from sympy import Poly, ZZ, symbols
        except ImportError:
            return None

        unknown_bits = 8 * unknown_bytes
        x_bound = 1 << unknown_bits
        if x_bound ** (e * lattice_m - 1) >= n ** (lattice_m - 1):
            return None

        known_part = prefix << unknown_bits
        # f(x) = (known_part + x)^e - c, monic and zero modulo n at the target.
        f = [comb(e, k) * known_part ** (e - k) for k in range(e + 1)]
        f[0] -= c

        dimension = e * lattice_m
        basis = IntegerMatrix(dimension, dimension)
        row = 0
        f_power = [1]

        # Shifts n^(m-i) * x^j * f(x)^i, 0 <= i < m, 0 <= j < e.
        for i in range(lattice_m):
            scale = n ** (lattice_m - i)
            for j in range(e):
                shifted = _shift_scale(f_power, j, scale)
                for column, coefficient in enumerate(shifted):
                    basis[row, column] = coefficient * (x_bound ** column)
                row += 1
            f_power = _mul(f_power, f)

        LLL.reduction(basis)

        x = symbols("x")
        for row_index in range(dimension):
            coefficients = []
            valid = True
            for column in range(dimension):
                divisor = x_bound ** column
                value = int(basis[row_index, column])
                if value % divisor:
                    valid = False
                    break
                coefficients.append(value // divisor)
            if not valid or not any(coefficients):
                continue

            polynomial = Poly.from_list(
                list(reversed(coefficients)), gens=x, domain=ZZ
            )
            for root in polynomial.ground_roots():
                if not getattr(root, "is_Integer", False):
                    continue
                suffix = int(root)
                if not 0 <= suffix < x_bound:
                    continue
                message = known_part + suffix
                if message < n and pow(message, e, n) == c:
                    return Result(
                        plaintext=message,
                        reasoning=(
                            "Coppersmith/LLL recovered a known-prefix message "
                            f"with a {unknown_bits}-bit suffix (e={e}, m={lattice_m})."
                        ),
                    )
        return None
