# Trial division

**Precondition:** n has a prime factor small enough to divide into (configurable
limit; default checks up to 10^6).

**Math:** if p | n and p <= limit, then n % p == 0 for some p found by direct
search. Trivial, but catches badly generated or accidentally small keys fast.

**Limits:** useless once every factor exceeds the trial limit — Pollard rho
or Fermat take over there. Cost scales linearly with the limit, so it is only
ever tried first because `score()` makes it essentially free to rule out.