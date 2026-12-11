"""Number theory primitives for RSA-Slicer (standard library only)."""

import random as _random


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


def crt(residues: list[int], moduli: list[int]) -> int:
    """Chinese Remainder Theorem for pairwise-coprime moduli.

    Returns the unique x in [0, N), N = product of moduli,
    with x % moduli[i] == residues[i] for every i.
    Raises ValueError if the moduli are not pairwise coprime.
    """
    if not moduli or len(residues) != len(moduli):
        raise ValueError("need equal-length, non-empty residues and moduli")
    n_total = 1
    for m in moduli:
        n_total *= m
    x = 0
    for r, m in zip(residues, moduli):
        n_i = n_total // m
        x += r * n_i * modinv(n_i, m)  # modinv fails if not coprime
    return x % n_total


def isqrt(n: int) -> int:
    """Floor of the square root of n, using integer Newton iteration."""
    if n < 0:
        raise ValueError("isqrt of negative number")
    if n == 0:
        return 0
    x = 1 << ((n.bit_length() + 1) // 2)  # starts at or above sqrt(n)
    while True:
        y = (x + n // x) // 2
        if y >= x:  # stopped decreasing: x is the floor
            return x
        x = y


def iroot(n: int, k: int) -> int:
    """Floor of the k-th root of n, using integer Newton iteration."""
    if n < 0 or k < 1:
        raise ValueError("need n >= 0 and k >= 1")
    if n < 2 or k == 1:
        return n
    x = 1 << ((n.bit_length() + k - 1) // k)  # starts at or above n^(1/k)
    while True:
        y = ((k - 1) * x + n // x ** (k - 1)) // k
        if y >= x:
            return x
        x = y


_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def is_probable_prime(n: int, rounds: int = 40, rng=None) -> bool:
    """Miller-Rabin primality test.

    A composite n passes one random round with probability <= 1/4,
    so the error chance is at most 4**-rounds.
    """
    if n < 2:
        return False
    for p in _SMALL_PRIMES:  # quick exit; afterwards n > 37 and has no small factor
        if n == p:
            return True
        if n % p == 0:
            return False

    d, s = n - 1, 0  # write n - 1 = 2**s * d with d odd
    while d % 2 == 0:
        d //= 2
        s += 1

    rng = rng or _random.SystemRandom()
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow_mod(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:  # never hit n-1: a is a witness, n is composite
            return False
    return True


def gen_prime(bits: int, rng=None) -> int:
    """Return a random probable prime with exactly `bits` bits."""
    if bits < 2:
        raise ValueError("bits must be at least 2")
    rng = rng or _random.SystemRandom()
    while True:
        # force the top bit (exact length) and the bottom bit (odd)
        candidate = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(candidate, rng=rng):
            return candidate