# Factor n from a known d

**Precondition:** the private exponent d has leaked (e.g. from a parsed
PEM key or a side channel), but p and q have not.

**Math:** e*d - 1 = k*phi(n) is even; write it as 2^s * t with t odd. For a
random base g, repeatedly squaring g^t mod n starting from the bottom
usually hits a nontrivial square root of 1 modulo n (something other than
+-1) before reaching 1, because n is composite with two distinct prime
factors. gcd(that root - 1, n) then splits n.

**Limits:** needs d itself, not just e and n — this is a leaked-secret
attack, not a from-scratch factoring method. A handful of random bases
(about 20) suffice with overwhelming probability.