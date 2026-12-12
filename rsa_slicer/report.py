"""Turn a TriageReport into human-readable text for the CLI."""

from rsa_slicer.triage import TriageReport

_BAR = "-" * 60


def _format_hex(x: int | None) -> str:
    if x is None:
        return "?"
    return hex(x)


def format_report(report: TriageReport, verbose: bool = False) -> str:
    """Render a TriageReport as plain text.

    verbose=True includes every attack tried (with score, time, outcome),
    not just the winner.
    """
    lines: list[str] = []

    if report.winner is None:
        lines.append("RESULT: no attack succeeded.")
        lines.append("The key appears resistant to every attack that was tried.")
    else:
        res = report.result
        lines.append(f"RESULT: broken by '{report.winner}'")
        lines.append(f"REASON: {res.reasoning}")
        lines.append("")
        if res.p is not None and res.q is not None:
            lines.append(f"  p = {_format_hex(res.p)}")
            lines.append(f"  q = {_format_hex(res.q)}")
        if res.d is not None:
            lines.append(f"  d = {_format_hex(res.d)}")
        if res.plaintext is not None:
            lines.append(f"  recovered plaintext (int) = {_format_hex(res.plaintext)}")
            lines.append(f"  recovered plaintext (dec) = {res.plaintext}")

    if verbose or report.winner is None:
        lines.append("")
        lines.append(_BAR)
        lines.append(f"{'attack':<20}{'score':>8}{'time (s)':>12}  outcome")
        lines.append(_BAR)
        for entry in report.tried:
            lines.append(
                f"{entry['name']:<20}{entry['score']:>8.2f}"
                f"{entry['elapsed_s']:>12.3f}  {entry['outcome']}"
            )

    return "\n".join(lines)