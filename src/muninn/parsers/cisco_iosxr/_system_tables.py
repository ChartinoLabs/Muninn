"""Wrapped names and optional numeric columns in IOS-XR system tables."""

import re
from collections.abc import Iterator

from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.patterns import SEPARATOR_DASH_RE, SEPARATOR_DASH_SPACE_RE


def table_row(lines: Lines, prefix: str) -> str:
    """Join a name printed alone with its indented columns."""
    line = lines.require(".+")[0]
    if re.fullmatch(prefix, line) and lines.indent:
        return (line + " ").ljust(lines.indent) + lines.require(".+")[0]
    return line


def columns(line: str, *starts: int) -> list[str]:
    """Split an aligned row at column starts, preserving blank cells."""
    return [
        line[a:b].strip() for a, b in zip((0, *starts), (*starts, None), strict=True)
    ]


def integers(line: str, **values: str) -> dict[str, int]:
    """Omit unreported counts and identify the whole row on invalid input."""
    result = {}
    for key, value in values.items():
        if not value or placeholder(value):
            continue
        if not value.isdecimal():
            raise ValueError(line)
        result[key] = int(value)
    return result


_PLIM_HEADER = re.compile(r"Node\s+Type\s+PLIM\s+State\s+Config State")


def _plim_rows(lines: Lines, header: str) -> Iterator[dict[str, str]]:
    """Keep the PLIM and configuration columns in place even when blank."""
    starts = [header.index(label) for label in ("Type", "PLIM", "State", "Config")]
    lines.require(SEPARATOR_DASH_SPACE_RE.pattern)
    seen: dict[str, str] = {}
    while lines.line:
        line = table_row(lines, r"\d+/\S+")
        parts = re.split(r"\s{2,}", line)
        node, card, plim, state, config = (
            parts if len(parts) == 5 else columns(line, *starts)
        )
        if not (
            re.fullmatch(r"\d+/\S+", node) and re.fullmatch(r"\S+", card) and state
        ):
            raise ValueError(line)
        check_new(seen, node, line)
        seen[node] = card
        yield {
            "node": node,
            "type": card,
            "plim": plim,
            "state": state,
            "config_state": config,
        }


def platform_rows(output: str, standard: re.Pattern[str]) -> Iterator[dict[str, str]]:
    """Select the platform columns by heading in admin and XR mode."""
    in_table = False
    lines = Lines(without_prompt(output))
    while lines.line:
        line = lines.require(".+")[0]
        if not in_table and _PLIM_HEADER.fullmatch(line):
            yield from _plim_rows(lines, line)
            return
        if SEPARATOR_DASH_RE.fullmatch(line):
            in_table = True
        elif in_table and (match := standard.fullmatch(line)):
            yield match.groupdict("")
