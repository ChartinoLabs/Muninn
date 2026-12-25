"""Read IOS-XE command output bounded by an optional echo and prompt."""

import re

UNSET = {"-", "--", "n/a", "none", "unknown", "not set"}
PLACEHOLDER = "(?i:" + "|".join(sorted(UNSET)) + ")"
NUMBER = rf"(?:\d+|{PLACEHOLDER})"


def command_body(output: str, command: str) -> str:
    """Remove only the expected command at the start and a final prompt."""
    rows = output.strip().splitlines()
    if rows and re.fullmatch(r"[\w.-]+[#>]", rows[-1].strip()):
        rows.pop()
    if rows and re.fullmatch(
        rf"(?:[\w.-]+[#>]\s*)?{command}", " ".join(rows[0].split()), re.I
    ):
        rows.pop(0)
    body = "\n".join(rows).strip()
    if not body:
        raise ValueError("Missing command output")
    return body
