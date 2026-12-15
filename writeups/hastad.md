# Hastad's broadcast attack

**Precondition:** the same message m is encrypted with the same small e
under e or more different (pairwise-coprime) moduli.

**Math:** CRT combines the e ciphertexts into a value equal to m^e mod the
product of moduli. Since m^e is smaller than any individual n_i and smaller
than their product (once there are e of them), the CRT result equals m^e
exactly as an integer, so an integer e-th root recovers m.

**Limits:** needs at least e ciphertexts of the *same* message under
*different* moduli; padding each message differently (as real
implementations should) defeats it entirely.