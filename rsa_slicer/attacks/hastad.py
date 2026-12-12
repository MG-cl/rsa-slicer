"""Hastad's broadcast attack: the same message sent to e recipients with the
same small e lets CRT reconstruct m**e exactly, then an integer root recovers m."""

from rsa_slicer import config
from rsa_slicer.attacks.base import Attack, Result
from rsa_slicer.core.numtheory import crt, egcd, iroot


def _is_multi_key(params: dict) -> bool:
    return isinstance(params["n"], list) and isinstance(params.get("c"), list)


def hastad(params: dict) -> Result | None:
    if not _is_multi_key(params):
        return None
    ns, cs = params["n"], params["c"]
    e = params["e"]
    if not isinstance(e, int) or e > config.SMALL_E_MAX_EXPONENT:
        return None
    if len(ns) < e or len(ns) != len(cs):
        return None

    ns, cs = ns[:e], cs[:e]                      # e equations are enough
    for i in range(len(ns)):
        for j in range(i + 1, len(ns)):
            if egcd(ns[i], ns[j])[0] != 1:
                return None                       # CRT needs pairwise-coprime moduli

    combined = crt(cs, ns)                        # combined == m**e, exactly (no mod)
    m = iroot(combined, e)
    if m**e != combined:
        return None
    return Result(
        plaintext=m,
        reasoning=f"e = {e} and the same message was sent to {len(ns)} recipients: "
                  f"CRT reconstructed m**e exactly, then an integer {e}-th root gave m",
    )


class Hastad(Attack):
    name = "hastad_broadcast"

    def score(self, params: dict) -> float:
        if not _is_multi_key(params):
            return 0.0
        e = params["e"]
        if not isinstance(e, int) or e > config.SMALL_E_MAX_EXPONENT:
            return 0.0
        return 0.9 if len(params["n"]) >= e and len(params["n"]) == len(params["c"]) else 0.0

    def run(self, params: dict) -> Result | None:
        return hastad(params)