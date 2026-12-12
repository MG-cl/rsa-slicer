"""Batch GCD: find primes shared between many moduli (product + remainder trees)."""

import math

from rsa_slicer.attacks.base import Attack, Result, result_from_factors


def batch_gcd_values(ns: list[int]) -> list[int]:
    """For each n_i return gcd(n_i, product of all the other moduli)."""
    tree = [list(ns)]
    while len(tree[-1]) > 1:
        level = tree[-1]
        tree.append([
            level[i] * level[i + 1] if i + 1 < len(level) else level[i]
            for i in range(0, len(level), 2)
        ])
    rem = [tree[-1][0]]
    for level in reversed(tree[:-1]):
        rem = [rem[i // 2] % (level[i] ** 2) for i in range(len(level))]
    return [math.gcd(n, r // n) for n, r in zip(ns, rem)]


def _pick(value, i):
    return value[i] if isinstance(value, list) else value


def batch_gcd(params: dict) -> Result | None:
    ns = params["n"]
    if not isinstance(ns, list) or len(ns) < 2:
        return None
    gcds = batch_gcd_values(ns)
    broken = []  # (index, p, q)
    for i, (n, g) in enumerate(zip(ns, gcds)):
        if g == 1:
            continue
        if g == n:  # duplicate modulus, or both primes shared
            g = next(
                (h for j, m in enumerate(ns)
                 if j != i and m != n and 1 < (h := math.gcd(n, m)) < n),
                n,
            )
        if 1 < g < n:
            broken.append((i, g, n // g))
    if not broken:
        return None

    i, p, q = broken[0]
    c = params.get("c")
    one = {"n": ns[i], "e": _pick(params["e"], i),
           "c": _pick(c, i) if c is not None else None, "extras": {}}
    indices = [b[0] for b in broken]
    return result_from_factors(
        one, p, q,
        f"keys {indices} share a prime factor with another key "
        f"(batch GCD); recovered the secret for key {i}",
    )


class BatchGCD(Attack):
    name = "batch_gcd"

    def score(self, params: dict) -> float:
        ns = params["n"]
        return 0.9 if isinstance(ns, list) and len(ns) >= 2 else 0.0

    def run(self, params: dict) -> Result | None:
        return batch_gcd(params)