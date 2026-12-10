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
        if exp & 1:  # current bit is 1: multiply
            result = (result * base) % mod
        base = (base * base) % mod  # square for the next bit
        exp >>= 1
    return result


def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclid. Returns (g, x, y) with a*x + b*y == g == gcd(a, b)."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    if old_r < 0:
        return -old_r, -old_x, -old_y
    return old_r, old_x, old_y


def modinv(a: int, m: int) -> int:
    """Return x in [0, m) with (a * x) % m == 1. Raises ValueError if none exists."""
    if m < 1:
        raise ValueError("modulus must be positive")
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("inverse does not exist (gcd(a, m) != 1)")
    return x % m