import pytest

from rsa_slicer.parser import ParseError, parse_file, parse_int, parse_text


def test_parse_int_formats():
    assert parse_int("123") == 123
    assert parse_int("0x1F") == 31
    assert parse_int("0b101") == 5
    assert parse_int("1_000") == 1000
    assert parse_int("007") == 7          # leading zeros are decimal


def test_parse_int_invalid():
    for bad in ("", "abc", "0xZZ", "12.5"):
        with pytest.raises(ParseError):
            parse_int(bad)


def test_single_key():
    p = parse_text("n = 3233\ne = 17\nc = 2790\n")
    assert p == {"n": 3233, "e": 17, "c": 2790, "extras": {}}


def test_hex_comments_and_colon():
    p = parse_text("# demo\nn: 0xC9F  # modulus\ne = 0x11\n\nc = 5\n")
    assert (p["n"], p["e"], p["c"]) == (0xC9F, 17, 5)


def test_multi_key_repeated_numbered_and_comma():
    text = "n1 = 10\nn2 = 20\nn = 30\ne = 3\nc = 1, 2, 3\n"
    p = parse_text(text)
    assert p["n"] == [10, 20, 30]
    assert p["e"] == 3
    assert p["c"] == [1, 2, 3]


def test_extras_and_defaults():
    p = parse_text("n = 77\np_high = 0x70\n")
    assert p["e"] == 65537
    assert p["c"] is None
    assert p["extras"] == {"p_high": 0x70}


def test_errors_report_line_numbers():
    with pytest.raises(ParseError, match="line 2"):
        parse_text("n = 5\nthis is not valid\n")
    with pytest.raises(ParseError, match="line 1"):
        parse_text("n = 12ab\n")
    with pytest.raises(ParseError, match="missing modulus"):
        parse_text("e = 3\n")


def test_parse_file(tmp_path):
    f = tmp_path / "challenge.txt"
    f.write_text("n = 3233\ne = 17\nc = 2790\n")
    assert parse_file(str(f))["n"] == 3233