"""Bleichenbacher's e=3 RSA signature forgery (2006).

Exploits verifiers that check a PKCS#1 v1.5 signature's padding/hash
prefix without confirming the garbage suffix is actually zero. We build
a block 00 01 FF 00 || ASN1(hash_alg) || digest, left-justified in a
byte string of modulus length, then search for a suffix making the
whole integer a perfect cube -- so cube-rooting it (no private key
needed) gives a valid "signature".
"""

import hashlib

from rsa_slicer.attacks.base import Attack, Result
from rsa_slicer.core.numtheory import iroot
from rsa_slicer.core.rsa import bytes_to_int, int_to_bytes

# DigestInfo ASN.1 prefixes (RFC 8017, common hash algorithms)
_ASN1_PREFIX = {
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
}


def build_forged_block(digest_bytes: bytes, hash_name: str, n_bytes: int) -> int:
    """Build 00 01 FF 00 || ASN1 || digest || garbage, n_bytes long,
    then grow it towards the next perfect cube that still starts with
    that prefix (keeping the top bits fixed, the tail free)."""
    prefix = bytes([0x00, 0x01, 0xFF, 0x00]) + _ASN1_PREFIX[hash_name] + digest_bytes
    if len(prefix) > n_bytes:
        raise ValueError("modulus too small for this hash's padded block")

    pad_len = n_bytes - len(prefix)
    prefix_int = bytes_to_int(prefix)
    # The forged integer F must satisfy: prefix_int * 2**(8*pad_len) <= F < (prefix_int+1) * 2**(8*pad_len)
    low = prefix_int << (8 * pad_len)
    high = (prefix_int + 1) << (8 * pad_len)

    cube_root = iroot(low, 3)
    if cube_root**3 < low:
        cube_root += 1
    forged = cube_root**3
    if forged >= high:
        raise ValueError("no perfect cube fits in this padding slack: pick a smaller e "
                          "or recheck the prefix/modulus size")
    return forged


def verify_sloppy(n: int, signature_int: int, digest_bytes: bytes, hash_name: str, e: int = 3) -> bool:
    """A deliberately buggy PKCS#1 v1.5-style verifier: checks the prefix
    of s**e, but not that the suffix is actually zero-padded. This is what
    Bleichenbacher's forgery defeats."""
    block = pow(signature_int, e, n)
    n_bytes = (n.bit_length() + 7) // 8
    # int_to_bytes gives the minimal encoding, which drops the leading 0x00
    # byte (it carries no value). Pad back out to the full modulus width so
    # the needle -- which starts with 0x00 01 -- can actually match.
    block_bytes = int_to_bytes(block).rjust(n_bytes, b"\x00")
    needle = bytes([0x00, 0x01, 0xFF, 0x00]) + _ASN1_PREFIX[hash_name] + digest_bytes
    return block_bytes.startswith(needle)


def bleichenbacher_forge(message: bytes, n: int, hash_name: str = "sha256", e: int = 3):
    """Forge a signature over `message` for a sloppy e=3 PKCS#1 v1.5 verifier.

    Returns the forged integer signature s, such that s**3 (as bytes) starts
    with the correct padding + ASN.1 + digest prefix for `message`.
    """
    if e != 3:
        raise ValueError("this classic construction targets e = 3")
    digest = hashlib.new(hash_name, message).digest()
    n_bytes = (n.bit_length() + 7) // 8
    forged_int = build_forged_block(digest, hash_name, n_bytes)

    s = iroot(forged_int, 3)
    if s**3 != forged_int:
        raise ValueError("internal error: build_forged_block did not return a perfect cube")
    return s


class BleichenbacherE3(Attack):
    name = "bleichenbacher_e3"

    def score(self, params: dict) -> float:
        extras = params.get("extras", {})
        if params.get("e") == 3 and extras.get("sloppy_verifier"):
            return 0.9
        return 0.0

    def run(self, params: dict) -> Result | None:
        extras = params.get("extras", {})
        if params.get("e") != 3 or not extras.get("sloppy_verifier"):
            return None
        message = extras.get("message")
        if message is None:
            return None
        hash_name = extras.get("hash_name", "sha256")

        s = bleichenbacher_forge(message, params["n"], hash_name=hash_name)
        return Result(
            plaintext=s,
            reasoning=f"Forged an e=3 signature over the message by finding a "
                      f"perfect cube whose top bytes match the PKCS#1 v1.5 "
                      f"padding/ASN.1/{hash_name}-digest prefix, exploiting a "
                      f"verifier that doesn't check the zero suffix",
        )