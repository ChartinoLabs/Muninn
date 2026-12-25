"""IOS-XE command echoes and prompts."""

import re


def command_body(output: str, command: str) -> str:
    """Remove a matching initial echo and final prompt, preserving table spacing."""
    lines = output.strip().splitlines()
    if lines and re.fullmatch(
        rf"(?:\S+[>#]\s*)?(?:{command})", " ".join(lines[0].split()), re.IGNORECASE
    ):
        lines.pop(0)
    if lines and re.fullmatch(r"\S+[>#]", lines[-1].strip()):
        lines.pop()
    return "\n".join(lines)
