"""Textbook RSA built on rsa_slicer.core.numtheory (no padding, by design).

Raw RSA is deliberately used here: the attacks in this project target
unpadded or badly padded RSA, as seen in CTF challenges.
"""

from dataclasses import dataclass

from rsa_slicer.core.numtheory import egcd, gen_prime, modinv, pow_mod


@dataclass(frozen=True)
class RSAKey:
    n: int
    e: int
    d: int
    p: int
    q: int

    @property
    def public(self) -> tuple[int, int]:
        return self.n, self.e

    @property
    def private(self) -> tuple[int, int]:
        return self.n, self.d


def bytes_to_int(data: bytes) -> int:
    """Big-endian bytes -> int."""
    return int.from_bytes(data, "big")


def int_to_bytes(x: int) -> bytes:
    """Int -> shortest big-endian bytes (b'' is not produced; 0 gives b'\\x00')."""
    if x < 0:
        raise ValueError("negative integer")
    return x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")


def keygen(bits: int = 1024, e: int = 65537, rng=None) -> RSAKey:
    """Generate an RSA key whose modulus has exactly `bits` bits."""
    if bits < 16 or bits % 2:
        raise ValueError("bits must be even and at least 16")
    if e < 3 or e % 2 == 0:
        raise ValueError("e must be odd and >= 3")
    half = bits // 2
    while True:
        p = gen_prime(half, rng=rng)
        q = gen_prime(half, rng=rng)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:      # two top-bit primes can give bits-1
            continue
        phi = (p - 1) * (q - 1)
        if egcd(e, phi)[0] != 1:        # e must be invertible mod phi
            continue
        return RSAKey(n=n, e=e, d=modinv(e, phi), p=p, q=q)


def _check_range(x: int, n: int, name: str) -> None:
    if not 0 <= x < n:
        raise ValueError(f"{name} must satisfy 0 <= {name} < n")


def encrypt(m: int, e: int, n: int) -> int:
    _check_range(m, n, "m")
    return pow_mod(m, e, n)


def decrypt(c: int, d: int, n: int) -> int:
    _check_range(c, n, "c")
    return pow_mod(c, d, n)


def decrypt_crt(c: int, key: RSAKey) -> int:
    """Decrypt using the CRT speed-up (about 4x faster than plain decrypt)."""
    _check_range(c, key.n, "c")
    dp = key.d % (key.p - 1)
    dq = key.d % (key.q - 1)
    m_p = pow_mod(c, dp, key.p)
    m_q = pow_mod(c, dq, key.q)
    h = (modinv(key.q, key.p) * (m_p - m_q)) % key.p   # Garner's formula
    return m_q + h * key.q


def sign(m: int, d: int, n: int) -> int:
    """Raw signature: m^d mod n."""
    _check_range(m, n, "m")
    return pow_mod(m, d, n)


def verify(s: int, m: int, e: int, n: int) -> bool:
    """True iff s^e mod n == m."""
    if not (0 <= s < n and 0 <= m < n):
        return False
    return pow_mod(s, e, n) == m