# Pollard's p-1

**Precondition:** p - 1 is B-smooth (every prime factor of p - 1 is <= B)
for some B the attacker can afford to use as an exponent bound.

**Math:** if p - 1 divides M = lcm(1..B), Fermat's little theorem gives
a^M = 1 (mod p) for any a coprime to p. Computing a^M mod n and taking
gcd(a^M - 1, n) then reveals p (since p | a^M - 1 but usually q does not).

**Limits:** does nothing if q - 1 is also smooth with the same bound (both
factors appear in the gcd, giving n back) or if neither p-1 nor q-1 is
smooth at all — which is true for primes chosen to resist this (a
"strong prime").