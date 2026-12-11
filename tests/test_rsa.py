import random

import pytest

from rsa_slicer.core.rsa import (
    RSAKey,
    bytes_to_int,
    decrypt,
    decrypt_crt,
    encrypt,
    int_to_bytes,
    keygen,
    sign,
    verify,
)


def _keys(count, bits, seed):
    rng = random.Random(seed)
    return [keygen(bits, rng=rng) for _ in range(count)], rng


def test_keygen_structure():
    keys, _ = _keys(10, 256, 1)
    for k in keys:
        assert isinstance(k, RSAKey)
        assert k.p != k.q
        assert k.n == k.p * k.q
        assert k.n.bit_length() == 256
        assert (k.e * k.d) % ((k.p - 1) * (k.q - 1)) == 1


def test_encrypt_matches_builtin_pow():
    keys, rng = _keys(5, 256, 2)
    for k in keys:
        m = rng.randrange(k.n)
        assert encrypt(m, k.e, k.n) == pow(m, k.e, k.n)


def test_encrypt_decrypt_roundtrip():
    keys, rng = _keys(20, 512, 3)
    for k in keys:
        for _ in range(5):
            m = rng.randrange(k.n)
            c = encrypt(m, k.e, k.n)
            assert decrypt(c, k.d, k.n) == m


def test_decrypt_crt_matches_plain():
    keys, rng = _keys(10, 512, 4)
    for k in keys:
        m = rng.randrange(k.n)
        c = encrypt(m, k.e, k.n)
        assert decrypt_crt(c, k) == decrypt(c, k.d, k.n) == m


def test_sign_verify():
    keys, rng = _keys(10, 512, 5)
    for k in keys:
        m = rng.randrange(k.n)
        s = sign(m, k.d, k.n)
        assert verify(s, m, k.e, k.n)
        assert not verify(s, (m + 1) % k.n, k.e, k.n)       # wrong message
        assert not verify((s + 1) % k.n, m, k.e, k.n)       # tampered signature


def test_bytes_roundtrip():
    for data in (b"flag{rsa_is_fun}", b"\x01", b"\xff" * 40):
        assert int_to_bytes(bytes_to_int(data)) == data
    assert int_to_bytes(0) == b"\x00"


def test_message_text_roundtrip():
    k = keygen(512, rng=random.Random(6))
    msg = b"flag{textbook_rsa}"
    c = encrypt(bytes_to_int(msg), k.e, k.n)
    assert int_to_bytes(decrypt(c, k.d, k.n)) == msg


def test_out_of_range_rejected():
    k = keygen(256, rng=random.Random(7))
    with pytest.raises(ValueError):
        encrypt(k.n, k.e, k.n)
    with pytest.raises(ValueError):
        encrypt(-1, k.e, k.n)
    with pytest.raises(ValueError):
        decrypt(k.n, k.d, k.n)


def test_keygen_invalid_params():
    with pytest.raises(ValueError):
        keygen(255)          # odd bit length
    with pytest.raises(ValueError):
        keygen(256, e=4)     # even exponent
    with pytest.raises(ValueError):
        keygen(256, e=1)


def test_keygen_small_e():
    k = keygen(256, e=3, rng=random.Random(8))
    assert k.e == 3
    m = 123456789
    assert decrypt(encrypt(m, k.e, k.n), k.d, k.n) == m