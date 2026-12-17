import pytest

from rsa_slicer.attacks.lattice_stereotyped import CoppersmithStereotyped
from rsa_slicer.parser import parse_text
from rsa_slicer.triage import ALL_ATTACKS


def known_prefix_case():
    pytest.importorskip("fpylll")
    pytest.importorskip("sympy")

    # Two known 32-bit primes; e is invertible modulo phi(n).
    p = 4294967291
    q = 4294967279
    n = p * q
    e = 3

    prefix = b"CTF{"
    suffix = b"Z"
    message = (int.from_bytes(prefix, "big") << 8) | int.from_bytes(suffix, "big")
    ciphertext = pow(message, e, n)

    params = {
        "n": n,
        "e": e,
        "c": ciphertext,
        "extras": {
            "prefix": int.from_bytes(prefix, "big"),
            "unknown_bytes": 1,
            "lattice_m": 4,
        },
    }
    return params, message


def test_coppersmith_recovers_known_prefix_message():
    params, expected = known_prefix_case()
    attack = CoppersmithStereotyped()

    assert attack.score(params) > 0
    result = attack.run(params)

    assert result is not None
    assert result.plaintext == expected
    assert pow(result.plaintext, params["e"], params["n"]) == params["c"]


def test_coppersmith_ignores_missing_hints():
    attack = CoppersmithStereotyped()
    params = {"n": 3233, "e": 3, "c": 123, "extras": {}}

    assert attack.score(params) == 0
    assert attack.run(params) is None


def test_parser_preserves_coppersmith_hints():
    params = parse_text(
        "n = 3233\n"
        "e = 3\n"
        "c = 123\n"
        "prefix = 0x414243\n"
        "unknown_bytes = 1\n"
        "lattice_m = 4\n"
    )

    assert params["extras"] == {
        "prefix": 0x414243,
        "unknown_bytes": 1,
        "lattice_m": 4,
    }


def test_coppersmith_is_registered_with_triage():
    assert any(
        attack.name == "coppersmith_stereotyped"
        for attack in ALL_ATTACKS
    )
