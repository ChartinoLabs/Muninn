"""Handle shell prompts around Linux command output."""

import re


def command_lines(output: str, command: str | re.Pattern[str]) -> list[str]:
    """Remove the initial shell echo and final prompt only."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    prompt = r"(?:\[[^\]]+\]|\S*?)[#$>]"
    echo = re.escape(command) if isinstance(command, str) else command.pattern
    if lines and re.fullmatch(rf"{prompt}\s*(?:{echo})", lines[0]):
        lines.pop(0)
    if lines and re.fullmatch(prompt, lines[-1]):
        lines.pop()
    return lines
