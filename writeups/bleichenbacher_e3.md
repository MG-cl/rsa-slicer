# Bleichenbacher e=3 signature forgery

**Preconditions:** signer uses RSA with e = 3 and PKCS#1 v1.5 signatures, and
the *verifier* checks the padded hash as a byte-string prefix match rather
than confirming the suffix is exactly zero-padded out to the full modulus
length.

**Math:** a correct signature block is
`00 01 FF...FF 00 || ASN1(hash) || digest`, right-aligned to len(n) bytes.
A sloppy check only confirms the left-hand prefix
`00 01 FF 00 || ASN1(hash) || digest` appears, ignoring the trailing bytes.
That leaves enormous freedom in the low-order bytes -- enough that a perfect
cube is guaranteed to exist with that prefix (the search space per "slot" of
free bits is roughly `2^(8*pad_len)`, so cube roots are dense enough that one
always lands in range). The attacker computes the cube root of the smallest
such integer and submits it directly as "s"; no private key is touched.

**Limits:** only breaks the *signature* scheme, not decryption. Requires
e = 3 (or another small e with equivalent slack) and a genuinely sloppy
verifier -- a correct implementation that checks every byte (or uses a
constant-size, right-justified comparison) is immune. This is exactly the
historical bug class behind the 2006 OpenSSL/NSS/GnuTLS/Firefox disclosures.