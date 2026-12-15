# Batch GCD

**Precondition:** two or more RSA keys in the challenge share a prime
factor (a known real-world failure mode from weak entropy at key-generation
time).

**Math:** instead of O(k^2) pairwise gcd(n_i, n_j) calls, build a product
tree over all moduli, then a remainder tree, giving gcd(n_i, product of all
others) for every i in roughly O(k log^2 k) time — practical even across
millions of keys.

**Limits:** needs at least two moduli in the input and only finds *shared*
primes; a modulus with no shared factor is reported as untouched.