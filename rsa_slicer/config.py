"""Tunable limits, kept out of the attack logic."""

TRIAL_DIVISION_LIMIT = 1_000_000   # largest divisor trial division will try
FERMAT_MAX_ITERATIONS = 100_000    # Fermat steps before giving up
SCORE_PROBE_ITERATIONS = 20        # cheap Fermat probe used only for scoring
SMALL_PRIME_LIMIT = 70_000          # primes used by the quick gcd probe in score()
RHO_SCORE_MAX_BITS = 96            # score() only 
SMALL_E_MAX_EXPONENT = 31   # e above this is never worth an integer-root checktrusts rho on small moduli
FACTOR_FROM_D_TRIES = 20   # random bases tried when factoring n from a known d
TRIAGE_TIMEOUT_S = 5.0      # wall-clock budget per attack during triage
TRIAGE_MIN_SCORE = 0.0      # only attacks scoring at or below this are skipped