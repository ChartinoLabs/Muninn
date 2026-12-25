"""Parse IOS-XE 'show ip cef summary' and 'show ipv6 cef summary' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

from ._cef import CefTable, table_counts, table_epoch
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_cef_summary import CefSummaryWithNulls


class CefSummary(TypedDict):
    """CEF status and per-VRF counters."""

    status: str
    vrfs: dict[VrfName, CefTable]


@register(OS.CISCO_IOSXE, "show ipv6 cef summary")
@register(OS.CISCO_IOSXE, "show ip cef summary")
class ShowIpCefSummaryParser(BaseParser[CefSummary, "CefSummaryWithNulls"]):
    """Parse the IPv4 or IPv6 CEF summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> CefSummary:
        """Read the status and each table."""
        body = command_body(output, "show ipv6 cef summary")
        lines = Lines(body)
        if not lines.next_line.startswith("IPv6 CEF is "):
            return _ipv4_summary(output)
        status = lines.expect(r"IPv6 CEF is (.+?)\.?")[1]
        vrfs: dict[str, CefTable] = {}
        while lines.rows:
            name = lines.expect(r"VRF (\S+)")[1]
            if name in vrfs:
                raise ValueError(f"Duplicate CEF VRF: {name}")
            table: CefTable = {}
            table_counts(lines, table)
            table_epoch(lines, table)
            if not table:
                raise ValueError(f"Missing CEF counters for {name}: {lines.next_line}")
            vrfs[name] = table
        if not vrfs:
            raise ValueError("Missing CEF summary")
        return {"status": status, "vrfs": vrfs}


def _ipv4_summary(output: str) -> CefSummary:
    """Keep the original IPv4 handling of optional rows and counter order."""
    status = ""
    vrfs: dict[str, CefTable] = {}
    table = None
    for raw in output.splitlines():
        line = raw.strip()
        if line.startswith("IPv4 CEF is "):
            status = line.removeprefix("IPv4 CEF is ")
        elif re.fullmatch(r"VRF \S+", line):
            table = vrfs.setdefault(line[4:].strip(), {})
        elif table is not None:
            _parse_counter(line, table)
    if not status or not any(vrfs.values()):
        raise ValueError("Missing CEF summary")
    return {"status": status, "vrfs": vrfs}


def _parse_counter(line: str, table: CefTable) -> None:
    if m := re.fullmatch(r"(\d+) prefixes \((\d+)/(\d+) fwd/non-fwd\)", line):
        table["prefixes"], table["forwarding"], table["non_forwarding"] = map(
            int, m.groups()
        )
    elif m := re.fullmatch(r"Table id (\S+)", line):
        table["table_id"] = m[1]
    elif m := re.fullmatch(
        r"Database epoch:\s+(\d+) \((\d+) entries at this epoch\)", line
    ):
        table["epoch"], table["epoch_entries"] = map(int, m.groups())
    elif line.startswith(("Database epoch:", "Table id")) or re.match(
        r"\d+ prefixes\b", line
    ):
        raise ValueError(f"Malformed CEF counter: {line}")
