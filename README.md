# RSA-Slicer

Automated RSA cryptanalysis toolkit for CTF players, students, and security
reviewers analyzing authorized RSA challenge data. Built for Winter of Code
9.0, CyberLabs Information Security Division, IIT (ISM) Dhanbad.

> **Warning:** `core/rsa.py` implements raw "textbook" RSA with no padding.
> This is deliberate — the attacks here target unpadded or badly padded RSA,
> exactly as seen in CTF challenges. Never use this to protect real data.

## What it does

Given a modulus `n`, exponent `e`, and (optionally) a ciphertext `c`,
RSA-Slicer tries a ranked set of attacks under strict time budgets, verifies
any result mathematically before reporting it, and explains *why* the key
was (or wasn't) breakable.

## Install

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -e .

## Use

    rsa-slicer challenge.txt
    rsa-slicer challenge.txt --verbose       # show every attack tried
    rsa-slicer challenge.txt --timeout 10    # per-attack timeout in seconds

Challenge file format (one `name = value` per line, `#` starts a comment,
values are decimal or `0x` hex, repeat/number/comma-separate for multi-key):

    n = 3233
    e = 17
    c = 2790

## Implemented

**Core (`core/`):** Miller-Rabin primality, modular exponentiation,
extended Euclid, CRT, integer sqrt/nth-root, keygen/encrypt/decrypt/
sign/verify, and a weak-key generator for every attack below.

**Tier 1 — Factoring & structural (`attacks/`):** trial division, Fermat,
Pollard p-1, Pollard rho, batch GCD.

**Tier 2 — Exponent & multi-key:** small-e root, Hastad's broadcast, common
modulus, Wiener's attack, factor-n-from-known-d.

**Tier 3 — Advanced:** Franklin-Reiter related-message attack, Bleichenbacher
e=3 signature forgery. Writeups for every attack live in `writeups/`.

**Tier 4 — Coppersmith small-root attacks:** experimental LLL-based attacks using `fpylll`:

- **Known-prefix message recovery** (`coppersmith_stereotyped`): attempts to recover a message when its prefix is known and its unknown suffix is small.
- **Partial-factor recovery** (`coppersmith_partial_factor`): attempts to recover an RSA factor when its high bits are known and its unknown low bits are small.

For known-prefix recovery, provide `prefix` as an integer, `unknown_bytes`, and optionally `lattice_m` in the challenge file. For partial-factor recovery, provide `p_high`, `unknown_bits`, and optionally `lattice_m`.

These methods are experimental and depend on accurate hints and bounds. Short-pad recovery is not implemented.

**Engine:** `triage.py` scores every attack, runs the top candidates in ranked order inside a separate, timed worker process, and stops at the first verified success. `report.py` renders the result (weakness found, evidence, recovered secret) as readable text.

## Run the tests

    python -m pytest -v

214 tests across number theory, RSA core, weak-key generators, all nine
Tier 1/2 attacks, both Tier 3 attacks, the triage engine, report formatting,
and the CLI.

## Project layout

    rsa_slicer/
      core/           numtheory.py, rsa.py, weakkeys.py
      attacks/        one file per attack, each with score()/run()
      parser.py       challenge file -> params dict
      triage.py       scoring + timed execution
      report.py       params/Result -> readable text
      cli.py          argparse entry point
    tests/            one file per module/tier
    writeups/         one markdown file per attack

## Environment

- OS: Windows 11 + Ubuntu on WSL2
- Python, Git: see `python3 --version` / `git --version`

## AI tool usage

Claude and ChatGPT were used to help structure, refine, and edit the wording
of the proposal and as a pair-programming aid while building this toolkit.
Every technical choice was reviewed, verified, and tested by me, and I can
explain all components independently.
