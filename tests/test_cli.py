import random

from rsa_slicer.cli import main
from rsa_slicer.core.weakkeys import gen_small_factor_key


def _write_challenge(tmp_path, case):
    text = f"n = {case['n']}\ne = {case['e']}\nc = {case['c']}\n"
    path = tmp_path / "challenge.txt"
    path.write_text(text)
    return str(path)


def test_cli_breaks_weak_key(tmp_path, capsys):
    case = gen_small_factor_key(bits=128, small_bits=16, rng=random.Random(1))
    path = _write_challenge(tmp_path, case)
    exit_code = main([path])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "trial_division" in out
    assert str(case["truth"]["m"]) in out


def test_cli_verbose_shows_attempt_table(tmp_path, capsys):
    case = gen_small_factor_key(bits=128, small_bits=16, rng=random.Random(2))
    path = _write_challenge(tmp_path, case)
    main([path, "--verbose"])
    out = capsys.readouterr().out
    assert "score" in out


def test_cli_missing_file_returns_error(capsys):
    exit_code = main(["/no/such/file.txt"])
    err = capsys.readouterr().err
    assert exit_code == 1
    assert "error" in err.lower()


def test_cli_bad_syntax_returns_error(tmp_path, capsys):
    path = tmp_path / "bad.txt"
    path.write_text("this is not valid\n")
    exit_code = main([str(path)])
    err = capsys.readouterr().err
    assert exit_code == 1
    assert "error" in err.lower()


def test_cli_strong_key_returns_two(tmp_path, capsys):
    from rsa_slicer.core.rsa import keygen

    k = keygen(256, rng=random.Random(3))
    path = tmp_path / "strong.txt"
    path.write_text(f"n = {k.n}\ne = {k.e}\n")
    exit_code = main([str(path), "--timeout", "1"])
    out = capsys.readouterr().out
    assert exit_code == 2
    assert "no attack succeeded" in out.lower()


def test_cli_timeout_flag_is_accepted(tmp_path, capsys):
    case = gen_small_factor_key(bits=128, small_bits=16, rng=random.Random(4))
    path = _write_challenge(tmp_path, case)
    exit_code = main([path, "-t", "2.5"])
    assert exit_code == 0