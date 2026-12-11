"""Parse challenge files into the `params` dict used by the attacks."""

import re

_LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*[=:]\s*(.+)$")
_MAIN = ("n", "e", "c")


class ParseError(ValueError):
    pass


def parse_int(token: str) -> int:
    """Decimal, or hex/binary/octal with a 0x/0b/0o prefix. '_' is ignored."""
    t = token.strip().replace("_", "").lower()
    if not t:
        raise ParseError("empty value")
    negative = t.startswith("-")
    body = t[1:] if negative else t
    base = 0 if body[:2] in ("0x", "0b", "0o") else 10
    try:
        value = int(body, base)
    except ValueError:
        raise ParseError(f"not a number: {token.strip()!r}") from None
    return -value if negative else value


def _collapse(values: list[int]):
    return values[0] if len(values) == 1 else values


def parse_text(text: str) -> dict:
    found: dict[str, list[int]] = {}
    extras: dict[str, int | list[int]] = {}
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        match = _LINE.match(line)
        if not match:
            raise ParseError(f"line {lineno}: expected 'name = value'")
        name, rhs = match.group(1).lower(), match.group(2)
        base = name.rstrip("0123456789")
        key = base if base in _MAIN else name
        try:
            values = [parse_int(tok) for tok in rhs.split(",")]
        except ParseError as exc:
            raise ParseError(f"line {lineno}: {exc}") from None
        found.setdefault(key, []).extend(values)

    if "n" not in found:
        raise ParseError("missing modulus 'n'")
    params = {
        "n": _collapse(found["n"]),
        "e": _collapse(found["e"]) if "e" in found else 65537,
        "c": _collapse(found["c"]) if "c" in found else None,
        "extras": {},
    }
    for key, values in found.items():
        if key not in _MAIN:
            params["extras"][key] = _collapse(values)
    return params


def parse_file(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        return parse_text(handle.read())