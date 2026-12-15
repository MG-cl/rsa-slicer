# Franklin-Reiter related-message attack

**Precondition:** two messages m1, m2 satisfy a known affine relation
(m2 = a*m1 + b), both encrypted under the same key and the same small e.

**Math:** (x - m1) divides both x^e - c1 and (a*x + b)^e - c2 as polynomials
over Z_n[x], since m1 is a root of the first and a root of the second after
the substitution. Computing their polynomial gcd via the Euclidean
algorithm (adapted to Z_n instead of a field) isolates that shared linear
factor directly, without factoring n.

**Limits:** requires a small e (so the polynomial degree stays manageable)
and a known relation between the two messages — doesn't apply to two
independent, unrelated plaintexts.