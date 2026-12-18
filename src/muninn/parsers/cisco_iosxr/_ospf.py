"""Shared readers for labelled IOS-XR OSPF records."""

import re
from collections.abc import Iterator
from typing import TypeVar, cast, get_type_hints

from muninn.patterns import IPV4_ADDRESS

T = TypeVar("T")


def insert(table: dict[str, T], key: str, value: T) -> None:
    """Reject duplicate identifiers in the same scope."""
    if key in table:
        raise ValueError(f"Duplicate OSPF key: {key}")
    table[key] = value


def sections(
    lines: list[str], prefix: str, pattern: str
) -> Iterator[tuple[re.Match[str], list[str]]]:
    """Group lines up to the next occurrence of a section header."""
    header = None
    body: list[str] = []
    for line in lines:
        if re.match(prefix, line):
            if header:
                yield header, body
            header = re.fullmatch(pattern, line)
            if not header:
                raise ValueError(f"Invalid OSPF header: {line}")
            body = []
        elif header:
            body.append(line)
    if header:
        yield header, body


def _field_match(pattern: str, tail: str, identity: bool) -> re.Match[str] | None:
    if identity:
        match = re.fullmatch(pattern, tail)
        if not match:
            raise ValueError(f"Invalid OSPF identity: {tail}")
        return match
    if tail.removeprefix(":").strip().lower() in {"", "-", "none", "n/a"}:
        return None
    # Require a complete leading value even if the rest of the wording differs.
    return re.match(pattern + r"(?=$|[\s,;]|\.(?:\s|$))", tail)


def fields(
    schema: type[T],
    lines: list[str],
    rules: dict[str, str],
    *,
    identities: tuple[str, ...] = (),
) -> T:
    """Read named fields after literal labels, using the schema for integers."""
    types = get_type_hints(schema)
    values: dict[str, object] = {}
    for line in lines:
        for label, pattern in rules.items():
            if not line.startswith(label):
                continue
            tail = line[len(label) :].strip()
            match = _field_match(pattern, tail, label in identities)
            if not match:
                break
            for name, value in match.groupdict().items():
                if value and value.lower() not in {"-", "none", "n/a"}:
                    if (
                        name in {"options", "lls_options", "flags", "hex_value"}
                        and name in values
                    ):
                        values[name] = f"{values[name]} {value}"
                    else:
                        insert(
                            values, name, int(value) if types[name] is int else value
                        )
            break
    return cast(T, values)


def logical_lines(output: str) -> list[str]:
    """Join wrapped values before splitting records into sections."""
    lines: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        previous = lines[-1] if lines else ""
        if line and (
            (
                previous.endswith(",")
                and previous.startswith(
                    (
                        "Options:",
                        "Options is ",
                        "LLS Options is ",
                        "Flags ",
                        "Timer intervals configured,",
                        "Neighbor priority is ",
                        "In the area ",
                        "Index ",
                        "Transit area ",
                        "Area ",
                        "Number of ",
                        "Ignore-",
                        "Microloop avoidance ",
                        "Segment Routing ",
                        "LDP Sync ",
                        "LSD ",
                    )
                )
            )
            or (
                previous.endswith(",")
                and re.match(rf"{IPV4_ADDRESS}\s", previous)
                and re.fullmatch(r"[\w,-]+", line)
            )
            or (previous.endswith(".") and line.startswith("Checksum Sum "))
            or (
                previous.startswith("Opaque link info value in Hex:")
                and re.fullmatch(r"[\da-fA-F]{2}(?:\s+[\da-fA-F]{2})*", line)
            )
        ):
            lines[-1] += " " + line
        else:
            lines.append(line)
    return lines


def tables(lines: list[str]) -> Iterator[tuple[str, str | None, list[str]]]:
    """Bound each table even when its LSA kind is unfamiliar."""
    for header, rows in sections(
        lines,
        r"[^#:%]+ Link States(?:\s|$)",
        r"(.+?) Link States(?: \(Area ([^)]+)\))?(?: .*)?",
    ):
        yield header[1], header[2], rows
