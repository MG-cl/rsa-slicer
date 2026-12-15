# Small-e root

**Precondition:** e is small (e.g. 3) and the message m satisfies m^e < n,
so no modular reduction occurred during encryption.

**Math:** c = m^e exactly (as integers, not just mod n), so m = floor(c^(1/e))
recovers it directly via Newton's method for integer roots.

**Limits:** fails the moment the message is padded or long enough that
m^e >= n, since then c = m^e mod n loses information that an integer root
cannot recover alone — this is exactly why real-world RSA always pads
before encrypting.