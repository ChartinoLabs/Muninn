"""Parse IOS-XE 'show ip cef summary' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_cef_summary import CefSummaryWithNulls


class CefTable(TypedDict):
    """CEF table counters."""

    prefixes: NotRequired[int]
    forwarding: NotRequired[int]
    non_forwarding: NotRequired[int]
    table_id: NotRequired[str]
    epoch: NotRequired[int]
    epoch_entries: NotRequired[int]


class CefSummary(TypedDict):
    """CEF status and per-VRF counters."""

    status: str
    vrfs: dict[VrfName, CefTable]


@register(OS.CISCO_IOSXE, "show ip cef summary")
class ShowIpCefSummaryParser(BaseParser[CefSummary, "CefSummaryWithNulls"]):
    """Parse the IPv4 CEF summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> CefSummary:
        """Read the status and each table."""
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
