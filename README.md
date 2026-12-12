# RSA-Slicer

Automated RSA cryptanalysis toolkit (Winter of Code 9.0, CyberLabs Infosec).
Educational project for authorized CTF and challenge data only.

> Warning: `core/rsa.py` implements raw "textbook" RSA with no padding.
> This is deliberate, because the attacks target unpadded or badly padded RSA.
> Never use it to protect real data.

## Status: Week 1 complete

- `core/numtheory.py`: pow_mod, egcd, modinv, crt, isqrt, iroot,
  Miller-Rabin (is_probable_prime), gen_prime
- `core/rsa.py`: keygen, encrypt, decrypt, decrypt_crt, sign, verify,
  bytes/int helpers
- `core/weakkeys.py`: weak-key generators for small factor, Fermat,
  small e, Hastad, common modulus, shared prime, Pollard p-1, Wiener
- Tests cross-check against Python's built-in `pow`, `math.gcd`, `math.isqrt`
- `attacks/`: Tier 1 done — trial division, Fermat, Pollard p-1, Pollard rho, batch GCD
  (each with score()/run(), verified results, and strict step/time budgets)
  - `parser.py`, `triage.py`, `report.py`, `cli.py`: full pipeline, installable as
  `rsa-slicer challenge.txt` (via `pip install -e .`)
- Week 2 complete: Tier 1 & 2 attacks (9 total), auto-diagnosis engine, CLI

## Run the tests

    python3 -m venv .venv
    source .venv/bin/activate
    pip install pytest
    python -m pytest -v

## Environment

- OS: Windows 11 + Ubuntu on WSL2
- Python, Git: see versions below

(paste the output of `python3 --version` and `git --version` here)