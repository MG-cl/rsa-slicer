# Fermat factorization

**Precondition:** |p - q| is small (close primes).

**Math:** n = a^2 - b^2 where a = (p+q)/2, b = (p-q)/2. Starting from
a = ceil(sqrt(n)) and incrementing, a^2 - n becomes a perfect square the
moment a = (p+q)/2 — convergence speed is proportional to |p - q|.

**Limits:** does nothing for primes generated independently at random, since
|p - q| is then roughly n^(1/2) on average. Only breaks keys with a flawed
generation process (e.g. picking q = next_prime(p + small_delta)).