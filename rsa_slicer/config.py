"""Tunable limits, kept out of the attack logic."""

TRIAL_DIVISION_LIMIT = 1_000_000   # largest divisor trial division will try
FERMAT_MAX_ITERATIONS = 100_000    # Fermat steps before giving up
SCORE_PROBE_ITERATIONS = 20        # cheap Fermat probe used only for scoring
SMALL_PRIME_LIMIT = 70_000          # primes used by the quick gcd probe in score()
RHO_SCORE_MAX_BITS = 96            # score() only trusts rho on small moduli