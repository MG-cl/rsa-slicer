"""Number theory primitives for RSA-Slicer (standard library only)."""


def pow_mod(base: int, exp: int, mod: int) -> int:
    """Compute (base ** exp) % mod by square-and-multiply.

    Requires exp >= 0 and mod >= 1.
    """
    if mod < 1:
        raise ValueError("modulus must be positive")
    if exp < 0:
        raise ValueError("exponent must be non-negative")
    result = 1 % mod
    base %= mod
    while exp > 0:
        if exp & 1:                 # current bit is 1: multiply
            result = (result * base) % mod
        base = (base * base) % mod  # square for the next bit
        exp >>= 1
    return result