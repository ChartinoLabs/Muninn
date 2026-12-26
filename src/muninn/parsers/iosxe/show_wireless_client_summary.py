"""Parse show wireless client summary on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import ClientMac, Lines
from muninn.parsers.iosxe._wireless import (
    CLIENT_HEADER,
    CLIENT_PREFIX,
    CLIENT_STATE,
    CLIENT_TYPE,
    client_row,
    fields,
    heading,
    read_count,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_wireless_client_summary import (
        ShowWirelessClientSummaryResultWithNulls,
    )


class WirelessClient(TypedDict, total=False):
    """AP association, authentication, and role."""

    ap_name: str
    type: str
    id: int
    state: str
    protocol: str
    method: str
    role: str


class ShowWirelessClientSummaryResult(TypedDict):
    """Associated and excluded clients keyed separately by MAC address."""

    number_of_clients: NotRequired[int]
    clients: dict[ClientMac, WirelessClient]
    number_of_excluded_clients: NotRequired[int]
    excluded_clients: NotRequired[dict[ClientMac, WirelessClient]]


_ROW = CLIENT_PREFIX + CLIENT_TYPE + CLIENT_STATE
_EXCLUDED = rf"Number of Excluded Clients:\s*({NUMBER})"


def _clients(
    lines: Lines, pattern: str, count: int | None, columns: str
) -> dict[str, WirelessClient]:
    clients: dict[str, WirelessClient] = {}
    while lines.next_line and not re.fullmatch(_EXCLUDED, lines.next_line):
        row = client_row(pattern, lines.rows.popleft(), columns)
        add(clients, row[1], cast(WirelessClient, fields(row, "id")), row[0])
    if not clients and count:
        raise ValueError("Missing wireless clients")
    return clients


@register(OS.CISCO_IOSXE, "show wireless client summary")
class ShowWirelessClientSummaryParser(
    BaseParser[
        ShowWirelessClientSummaryResult, "ShowWirelessClientSummaryResultWithNulls"
    ]
):
    """Parse show wireless client summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowWirelessClientSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        count = read_count(lines, "Number of Clients")
        columns = lines.next_line
        heading(lines, CLIENT_HEADER + " Role")
        result = ShowWirelessClientSummaryResult(
            clients=_clients(lines, _ROW + rf"\s+(?P<role>{CELL})", count, columns),
        )
        if count is not None:
            result["number_of_clients"] = count
        if total := lines.take(_EXCLUDED):
            excluded = int(total[1]) if total[1].isdecimal() else None
            if excluded is not None:
                result["number_of_excluded_clients"] = excluded
            if excluded or lines.next_line:
                columns = lines.next_line
                heading(lines, CLIENT_HEADER)
                result["excluded_clients"] = _clients(lines, _ROW, excluded, columns)
            elif excluded == 0:
                result["excluded_clients"] = {}
        lines.finish()
        return result
