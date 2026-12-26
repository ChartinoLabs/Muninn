"""Shared IOS-XE LISP instance selectors and wildcard output sections."""

import re
from collections.abc import Iterator
from typing import Annotated

from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import (
    add,
    blocks,
    cli_lines,
    is_placeholder,
    sparse_row,
)
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS
from muninn.schema import SchemaDoc

RouterId = Annotated[str, SchemaDoc("LISP router number.")]
InstanceId = Annotated[str, SchemaDoc("LISP instance ID (IID).")]
EidPrefix = Annotated[str, SchemaDoc("LISP EID prefix or any-mac.")]
Eid = Annotated[str, SchemaDoc("IP or MAC endpoint identifier.")]
DynamicName = Annotated[str, SchemaDoc("Dynamic-EID name.")]
Locator = Annotated[str, SchemaDoc("Locator address.")]
Publisher = Annotated[str, SchemaDoc("Publisher address with optional port.")]

IP_ADDRESS = rf"(?:{IPV4_ADDRESS}|[\da-fA-F]*:[\da-fA-F:]*:[\da-fA-F:]*)"
ADDRESS = rf"(?:{IP_ADDRESS}|{MAC_ADDRESS})"
INSTANCE = r"instance-id (?P<instance_id>\d+|\*)"
ROUTER_INSTANCE = rf"(?:(?P<lisp_id>\d+|all) )?{INSTANCE}"
LOCATOR = r"locator-table (?P<locator_table>[^|\s]+)"
VLAN = r"eid-table vlan (?P<vlan>\d+)"
PRIORITY_WEIGHT = rf"(?:(?P<priority>{NUMBER})/(?P<weight>{NUMBER})|{PLACEHOLDER})"
EID_PREFIX = rf"(?P<eid_prefix>{MAC_ADDRESS}(?:/\d+)?)"
EID_TABLE = r"eid-table (?:vrf )?(?P<eid_table>[^|\s]+)"
MAC_DISABLED = "% EID table not enabled for MAC."
_BANNER = r"Output for router lisp (\d+)(?: instance-id (\d+))?"


def lisp_lines(output: str, *, aligned: bool = False) -> list[str]:
    """Handle abbreviated and terminal-truncated LISP echoes."""
    lines = cli_lines(output, aligned=aligned)
    if lines and re.fullmatch(r"[\w.-]+[>#]", lines[0].strip()):
        lines = cli_lines("\n".join(lines[1:]), aligned=aligned)
    if lines and re.match(
        r"(?:[\w.-]+[>#]\s*)?(?:sh\s+lisp\s+|\$ )", lines[0].strip(), re.I
    ):
        lines.pop(0)
    return lines


def table_rows(
    header: str, lines: list[str], *, continuation: bool = False
) -> Iterator[str]:
    """Preserve empty cells and rejoin a wrapped first column."""
    gaps = tuple(m.end() - 1 for m in re.finditer(r"\s{2,}", header))
    rows = iter(lines)
    for line in rows:
        offset = 0
        if gaps and len(line) > gaps[0] and not re.search(r"\s", line):
            if not (rest := next(rows, "")):
                raise ValueError(f"Incomplete LISP row: {line}")
            offset = len(line) - gaps[0]
            line += " " + rest.lstrip()
        if continuation and gaps and line[: gaps[0] + 1].isspace():
            line = "-" + line[1:]
        if gaps and len(line.split()) < len(gaps) + 1:
            line = sparse_row(line, tuple(gap + offset for gap in gaps))
        yield line


def sections(
    output: str, *, aligned: bool = False, heading: str = ""
) -> Iterator[tuple[str | None, str | None, list[str]]]:
    """Keep the router and IID of each banner, including sections with errors."""
    lines = lisp_lines(output, aligned=aligned)
    lines = [line for line in lines if not re.fullmatch("={3,}", line)]
    if not lines:
        raise ValueError("Missing LISP output")
    if not re.fullmatch(_BANNER, lines[0]):
        if heading:
            for header, rows in blocks(lines, heading):
                yield None, None, [header[0], *rows]
        else:
            yield None, None, lines
        return
    for banner, body in blocks(lines, _BANNER):
        if not body:
            raise ValueError(f"Missing data for {banner[0]}")
        yield banner[1], banner[2], body


def check_scope(
    router: str | None,
    iid: str | None,
    reported_router: str | None,
    reported_iid: str,
    line: str,
) -> None:
    """Check repeated identifiers against their enclosing section."""
    if (router and reported_router and router != reported_router) or (
        iid and iid != reported_iid
    ):
        raise ValueError(f"Conflicting LISP identifiers: {line}")


def dynamic_tables(
    output: str, kind: str
) -> Iterator[tuple[str, str, str | None, list[str]]]:
    """Read dynamic-EID headings with or without an EID-table VRF."""
    pattern = (
        rf"LISP Dynamic EID {kind} for router (\d+), IID (\d+)"
        r'(?:, EID-table VRF "([^"]+)")?'
    )
    for router, iid, lines in sections(output, heading=pattern):
        if not (header := re.fullmatch(pattern, lines[0])):
            raise ValueError(f"Invalid dynamic-EID heading: {lines[0]}")
        check_scope(router, iid, header[1], header[2], lines[0])
        yield header[1], header[2], header[3], lines[1:]


def read_values(
    fields: dict[str, object],
    line: str,
    patterns: tuple[str, ...],
    integers: set[str],
) -> None:
    """Collect named fields from a single labeled LISP record line."""
    for pattern in patterns:
        if match := re.fullmatch(pattern, line):
            for name, value in match.groupdict().items():
                if (
                    value is None
                    or is_placeholder(value)
                    or value.lower() in {"unspecified", "unset", "none configured"}
                ):
                    continue
                if name in integers and not value.isdecimal():
                    raise ValueError(f"Invalid LISP counter: {line}")
                add(fields, name, int(value) if name in integers else value, line)
            return
    raise ValueError(f"Invalid LISP field: {line}")
