"""Handle shell prompts around Linux command output."""

import re


def command_lines(output: str, command: str) -> list[str]:
    """Remove the initial shell echo and final prompt only."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    prompt = r"(?:\[[^\]]+\]|\S*?)[#$>]"
    if lines and re.fullmatch(rf"{prompt}\s*{re.escape(command)}", lines[0]):
        lines.pop(0)
    if lines and re.fullmatch(prompt, lines[-1]):
        lines.pop()
    return lines
