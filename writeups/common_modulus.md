# Common modulus attack

**Precondition:** the same message is encrypted under the same n with two
different, coprime exponents e1, e2.

**Math:** Bezout's identity gives integers a, b with e1*a + e2*b = 1.
Then c1^a * c2^b = m^(e1*a) * m^(e2*b) = m^(e1*a + e2*b) = m (mod n), where a
negative exponent is handled via modular inverse.

**Limits:** requires reusing the exact same modulus n for both encryptions,
which responsible key management avoids — each recipient or each use should
generally get its own key pair.