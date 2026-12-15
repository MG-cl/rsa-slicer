# Pollard's rho

**Precondition:** n is composite with a factor roughly <= 2^48 or so for a
reasonable time budget — complexity is O(sqrt(p)) for the smallest factor p.

**Math:** iterating x -> x^2 + c (mod n) produces a sequence that, reduced
mod the smaller factor p, cycles ("rho" shaped) after about sqrt(p) steps.
Floyd's cycle detection (tortoise/hare) finds a collision x = y (mod p) while
x != y (mod n); then gcd(x - y, n) splits n.

**Limits:** step count grows with sqrt of the smallest factor, so balanced
1024+ bit RSA primes are completely out of reach — this only catches
accidentally small factors that trial division's limit missed.