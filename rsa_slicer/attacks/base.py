"""Common interface for every attack."""

from dataclasses import dataclass


@dataclass
class Result:
    """What an attack recovered. Unknown fields stay None."""

    p: int | None = None
    q: int | None = None
    d: int | None = None
    plaintext: int | None = None
    reasoning: str = ""


class Attack:
    """Base class. Subclasses set `name` and override score() and run().

    params: {"n": int | list[int], "e": int | list[int],
             "c": int | list[int] | None, "extras": dict}
    """

    name = "base"

    def score(self, params: dict) -> float:
        """Cheap heuristic in [0, 1]: how likely is this attack to work?

        Must be fast and must never raise on valid params.
        """
        raise NotImplementedError

    def run(self, params: dict) -> Result | None:
        """Try the attack. Return a Result on success, or None on failure."""
        raise NotImplementedError