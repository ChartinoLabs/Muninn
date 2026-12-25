"""Right-aligned counter tables shared by IOS-XE crypto reports."""

import re

from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import PLACEHOLDER, has_value


def counters(keys: tuple[str, ...], values: tuple[str | None, ...]) -> dict[str, int]:
    """Pair validated numeric captures with their fields, omitting placeholders."""
    return {key: int(value) for key, value in zip(keys, values, strict=True) if value}


def statistic_lines(output: str) -> list[str]:
    """Rejoin a wrapped name only when the next line contains just its cells."""
    rows: list[str] = []
    number = rf"(?:\d+(?:\.\d+)?|{PLACEHOLDER})"
    for line in cli_lines(output, aligned=True):
        if (
            rows
            and re.fullmatch(rf"\s+{number}(?:\s+{number})+", line)
            and re.fullmatch(r"\S+(?: \S+)*", rows[-1])
        ):
            rows[-1] += line
        else:
            rows.append(line)
    return rows


def statistic_row(
    line: str, header: str, fields: tuple[str, ...], *, label: str = r"\S+(?: \S+)*"
) -> tuple[str, dict[str, int | float]]:
    """Read complete rows by token, or locate sparse cells by heading end."""
    number = rf"(?:\d+(?:\.\d+)?|{PLACEHOLDER})"
    match = re.fullmatch(rf"({label})" + rf"\s+({number})" * len(fields), line)
    # A trailing number can be part of the label, e.g. "Create DH phase 1".
    # A single space before that suffix does not mark the start of Count.
    if match and (
        fields[-1] != "time_ms"
        or match.start(2) - match.end(1) > 1
        or match.end(2) >= header.index("Count")
    ):
        name, *values = match.groups()
    else:
        ends = [m.end() for m in re.finditer(r"\S+", header)][-len(fields) :]
        prefix = re.match(rf"({label})\s{{2,}}", line)
        if not prefix or len(line) > ends[-1]:
            raise ValueError(f"Invalid crypto statistic: {line}")
        name = prefix[1]
        values = [""] * len(fields)
        for token in re.finditer(rf"{PLACEHOLDER}|\S+", line[prefix.end() :]):
            end = prefix.end() + token.end()
            if end not in ends:
                raise ValueError(f"Misaligned crypto statistic: {line}")
            values[ends.index(end)] = token[0]
    result: dict[str, int | float] = {}
    for key, value in zip(fields, values, strict=True):
        if not has_value(value):
            continue
        if key == "time_ms" and re.fullmatch(r"\d+(?:\.\d+)?", value):
            result[key] = float(value)
        elif value.isdecimal():
            result[key] = int(value)
        else:
            raise ValueError(f"Invalid crypto statistic: {line}")
    return name, result
