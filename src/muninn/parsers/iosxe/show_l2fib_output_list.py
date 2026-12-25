"""Parse IOS-XE 'show l2fib output-list' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import Fields, add, cells, present
from muninn.parsers.iosxe._l2fib import (
    OutputListId,
    Ports,
    add_port,
    entries,
    fib_lines,
    fields,
)
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2fib_output_list import (
        ShowL2fibOutputListResultWithNulls,
    )


class OutputListEntry(TypedDict):
    """Bridge domain, counts, flags, and optional port details."""

    bridge_domain: NotRequired[int]
    reference_count: NotRequired[int]
    flags: NotRequired[str]
    port_count: NotRequired[int]
    ports: NotRequired[Ports]


class ShowL2fibOutputListResult(TypedDict):
    """Output lists by ID."""

    output_lists: dict[OutputListId, OutputListEntry]


_FIELDS: Fields = {
    "Bridge Domain": ("bridge_domain", int),
    "Reference Count": ("reference_count", int),
    "Flags": ("flags", str),
    "Port Count": ("port_count", int),
}


def _summary(rows: list[str]) -> dict[str, OutputListEntry]:
    if len(rows) < 3 or not SEPARATOR_DASH_SPACE_RE.fullmatch(rows[1]):
        raise ValueError(f"Incomplete output list table: {rows}")
    lists: dict[str, OutputListEntry] = {}
    starts = [m.start() for m in re.finditer(r"\S+", rows[0])]
    for row in rows[2:]:
        try:
            key, domain, count, flags = cells(row, starts)
            if not key.isdecimal():
                raise ValueError
            entry = OutputListEntry()
            if present(domain):
                entry["bridge_domain"] = int(domain)
            if present(count):
                entry["port_count"] = int(count)
            if present(flags):
                entry["flags"] = flags
        except ValueError as exc:
            raise ValueError(f"Invalid output list: {row}") from exc
        add(lists, key, entry, row)
    return lists


@register(
    OS.CISCO_IOSXE,
    r"show l2fib output-list (?P<output_id>\d+)",
    doc_template="show l2fib output-list <output-id>",
)
@register(OS.CISCO_IOSXE, "show l2fib output-list")
class ShowL2fibOutputListParser(
    BaseParser[ShowL2fibOutputListResult, "ShowL2fibOutputListResultWithNulls"]
):
    """Parse output lists and their bridge ports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> ShowL2fibOutputListResult:
        """Read output lists and their bridge ports."""
        rows = fib_lines(output)
        if rows and rows[0].split() == ["ID", "BD", "Port", "Flags"]:
            return ShowL2fibOutputListResult(output_lists=_summary(rows))
        result = ShowL2fibOutputListResult(output_lists={})
        for key, body in entries(rows, "ID"):
            values, port_rows = fields(body, _FIELDS, "Port(s)")
            ports = Ports()
            for row in port_rows:
                add_port(ports, row)
            entry = cast(OutputListEntry, values)
            if ports:
                entry["ports"] = ports
            add(result["output_lists"], key, entry, f"ID: {key}")
        return result
