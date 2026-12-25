"""Read command output, optional columns, and unique CLI labels."""

import re
from collections.abc import Iterable, Set
from typing import TypeGuard


def cli_lines(output: str, command: str) -> list[str]:
    """Remove a command echo and terminal prompts only at the boundaries."""
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    prompt = r"[^\s#>]*[>#]"
    if lines and re.fullmatch(rf"{prompt}\s*{re.escape(command)}", lines[0].strip()):
        lines.pop(0)
    if lines and re.fullmatch(prompt, lines[-1].strip()):
        lines.pop()
    return lines


def populated(value: str | None) -> TypeGuard[str]:
    """Check for a reported value in a field that permits placeholders."""
    return value is not None and value.lower() not in {
        "",
        "-",
        "--",
        "n/a",
        "unknown",
        "none",
        "(not set)",
        "not set",
    }


def labeled_fields(lines: Iterable[str], labels: Set[str]) -> dict[str, str]:
    """Validate a section and return its populated fields by printed label."""
    values: dict[str, str] = {}
    seen: set[str] = set()
    for line in lines:
        label, separator, value = line.partition(":")
        if not separator or label not in labels or label in seen:
            raise ValueError(f"Unexpected or duplicate field: {line}")
        seen.add(label)
        value = value.strip()
        if populated(value):
            values[label] = value
    return values


def unwrap_names(lines: list[str]) -> list[str]:
    """Join a lone first column to its indented continuation."""
    rows: list[str] = []
    for line in lines:
        if (
            rows
            and len(rows[-1].split()) == 1
            and line[0].isspace()
            and len(line.split()) > 1
        ):
            rows[-1] += " " + line.lstrip()
        else:
            rows.append(line)
    return rows
