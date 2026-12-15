# Wiener's attack

**Precondition:** the private exponent d < n^(1/4) / 3 (unusually small,
sometimes chosen for performance in broken implementations).

**Math:** since e*d = 1 + k*phi(n), dividing by d*n gives e/n ≈ k/d. For
small enough d this approximation is provably tight enough that k/d must
appear as one of the finitely many convergents of the continued-fraction
expansion of e/n. Testing each candidate (k, d) by solving the quadratic
p + q = n - phi + 1 either confirms or rules it out in O(1) per candidate.

**Limits:** standard key generation picks d of roughly the same size as n,
far above Wiener's bound, so this never applies to honestly generated keys.