# Coppersmith Partial-Factor Recovery

## What it targets

This attack attempts to factor an RSA modulus when the high bits of one prime factor are known and only a small number of its low bits are unknown.

Write the factor as:

\[
p = p_{\text{high}} \cdot 2^u + x
\]

where `u` is the number of unknown low bits and `x` is a small integer in the range `[0, 2^u)`.

## Mathematical idea

The polynomial

\[
f(x) = p_{\text{high}} \cdot 2^u + x
\]

has root `x` modulo the unknown prime factor `p` of `n`. Coppersmith's method uses an LLL-reduced lattice to search for sufficiently small roots modulo a large factor of `n`. The attack then computes a GCD with `n` to check whether the candidate reveals a nontrivial factor.

## Required challenge hints

Provide the known high bits of the factor and the number of unknown low bits as extra parameters:

```text
n = <RSA modulus>
e = <public exponent>
c = <ciphertext>
p_high = <known high bits of p, as an integer>
unknown_bits = <number of unknown low bits>
lattice_m = 4