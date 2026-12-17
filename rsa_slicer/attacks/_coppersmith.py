"""Univariate Coppersmith small-root helper for Tier 4 attacks."""

from __future__ import annotations

from math import gcd, isqrt


def small_roots(
    coefficients: list[int],
    modulus: int,
    bound: int,
    *,
    beta: float,
    m: int,
) -> list[int]:
    """Find small integer roots of a monic polynomial modulo a large factor.

    Coefficients are in low-to-high order. Supports beta=1 or beta=0.5.
    """
    if modulus <= 1 or bound <= 0 or m < 1 or beta not in (1, 0.5):
        return []

    try:
        from fpylll import IntegerMatrix, LLL
        from sympy import Poly, symbols
        from sympy.polys.domains import ZZ
    except ImportError:
        return []

    coeffs = list(coefficients)
    while len(coeffs) > 1 and coeffs[-1] == 0:
        coeffs.pop()

    degree = len(coeffs) - 1
    if degree < 1 or coeffs[-1] != 1:
        return []

    x = symbols("x")
    f = Poly.from_list(list(reversed(coeffs)), x, domain=ZZ)

    # Basis shifts: x^j * N^(m-i) * f(x)^i for i < m,
    # followed by x^j * f(x)^m.
    dimension = degree * (m + 1)
    basis = IntegerMatrix(dimension, dimension)
    row_index = 0

    for i in range(m):
        for j in range(degree):
            shifted = f**i * x**j * modulus ** (m - i)
            for col in range(dimension):
                basis[row_index, col] = int(shifted.nth(col)) * bound**col
            row_index += 1

    for j in range(degree):
        shifted = f**m * x**j
        for col in range(dimension):
            basis[row_index, col] = int(shifted.nth(col)) * bound**col
        row_index += 1

    try:
        LLL.reduction(basis)
    except Exception:
        return []

    threshold = modulus if beta == 1 else isqrt(modulus)
    roots: set[int] = set()

    for row in range(dimension):
        unscaled = []
        for col in range(dimension):
            value = int(basis[row, col])
            divisor = bound**col
            if value % divisor:
                break
            unscaled.append(value // divisor)
        else:
            if not any(unscaled):
                continue

            reduced = Poly.from_list(
                list(reversed(unscaled)),
                x,
                domain=ZZ,
            )
            try:
                candidates = reduced.ground_roots()
            except Exception:
                continue

            for candidate in candidates:
                if not candidate.is_Integer:
                    continue
                root = int(candidate)
                if abs(root) >= bound:
                    continue

                value = sum(
                    coefficient * root**power
                    for power, coefficient in enumerate(coeffs)
                )
                if gcd(modulus, abs(value)) >= threshold:
                    roots.add(root)

    return sorted(roots)
