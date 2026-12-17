# Coppersmith Known-Prefix Message Prototype

## Model

The message has the form `m = (prefix << (8 * unknown_bytes)) + x`, where
`x` is the unknown suffix. Given `n`, `e`, and `c`, construct the monic
polynomial

`f(x) = (prefix * 2^(8*unknown_bytes) + x)^e - c`

so the intended suffix satisfies `f(x) = 0 mod n`.

## Lattice

For integer parameters `m` and `e`, the prototype builds shifts

`n^(m-i) * x^j * f(x)^i`

for `0 <= i < m` and `0 <= j < e`, scales coefficient `k` by `X^k`,
and applies LLL with `fpylll`. Exact integer roots of reduced polynomials
are checked against the original RSA equation before a result is returned.

## Limits

This is an experimental univariate, known-prefix case. It does not implement
partial-factor or short-pad attacks. Success depends on the root size and
lattice parameters; failure does not show that the RSA key is secure.
Use only on authorized challenge data.
