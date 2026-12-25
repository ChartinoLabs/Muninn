"""Shared names and rows in IOS-XE inspection policies."""

import re
from typing import Annotated, Any

from muninn.parsers.iosxe._security import Lines
from muninn.schema import SchemaDoc

ClassMapName = Annotated[str, SchemaDoc("Class map name.")]
PolicyMapName = Annotated[str, SchemaDoc("Policy map name.")]
ParameterMapName = Annotated[str, SchemaDoc("Parameter map name.")]
ZonePairName = Annotated[str, SchemaDoc("Zone pair name.")]
Protocol = Annotated[str, SchemaDoc("Protocol name.")]


NUMBER = r"(?i:\d+|--?|none|unknown|not set|n/a)"


def counters(**fields: str) -> dict[str, Any]:
    """Convert NUMBER captures independently, omitting placeholder cells."""
    return {key: int(value) for key, value in fields.items() if value.isdecimal()}


def is_missing(value: str) -> bool:
    """Identify a placeholder in a setting or activity field."""
    return value.casefold() in {"-", "--", "none", "unknown", "not set", "n/a"}


def policy_lines(output: str) -> Lines:
    """Check unlabeled actions before Lines discards their indentation."""
    class_indent = 0
    for raw in output.expandtabs().splitlines():
        line = raw.strip()
        indent = len(raw) - len(raw.lstrip())
        if line.startswith(("Class ", "Class-map:")):
            class_indent = indent
        elif indent <= class_indent and re.fullmatch(r"\S+", line):
            raise ValueError(f"Unexpected row outside class: {line}")
    return Lines(output)


def join_class_headers(output: str) -> str:
    """Join a wrapped match type to the class name without changing indentation."""
    return re.sub(
        r"(Class-map[ \t]*:[ \t]*\S+)[ \t]*\n[ \t]*(?=\(\S+\))", r"\1 ", output
    )


def matches(lines: Lines) -> list[str]:
    """Read ordered match criteria, preserving repeated match types."""
    criteria: list[str] = []
    while match := lines.take(r"Match\s+(.+)"):
        value = " ".join(match[1].split())
        if not is_missing(value):
            criteria.append(value)
    return criteria
