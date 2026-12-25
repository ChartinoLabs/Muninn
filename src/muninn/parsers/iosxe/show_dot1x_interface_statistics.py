"""Dot1x per-port statistics on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines
from muninn.parsers.iosxe._security import PLACEHOLDER, has_value
from muninn.parsers.iosxe.show_dot1x_statistics import _KEY_MAP
from muninn.patterns import INTERFACE_ARGUMENT, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dot1x_interface_statistics import (
        ShowDot1xInterfaceStatisticsResultWithNulls,
    )

Role = Annotated[str, SchemaDoc("Dot1x port role.")]
_HEADER = r"Dot1x (\S+) Port Statistics for (\S+)"
_FIELDS = {**_KEY_MAP, "RxVersion": "rx_version", "LastRxSrcMAC": "last_rx_src_mac"}
_PAIR = re.compile(rf"(\w+)\s*=\s*({PLACEHOLDER}(?=\s|$)|\S+)\s*")


class PortStatistics(TypedDict):
    """Counters and last received frame information for one role."""

    rx_start: NotRequired[int]
    rx_logoff: NotRequired[int]
    rx_resp: NotRequired[int]
    rx_resp_id: NotRequired[int]
    rx_req: NotRequired[int]
    rx_invalid: NotRequired[int]
    rx_len_err: NotRequired[int]
    rx_total: NotRequired[int]
    tx_start: NotRequired[int]
    tx_logoff: NotRequired[int]
    tx_resp: NotRequired[int]
    tx_req: NotRequired[int]
    tx_req_id: NotRequired[int]
    tx_total: NotRequired[int]
    rx_version: NotRequired[int]
    last_rx_src_mac: NotRequired[str]


class ShowDot1xInterfaceStatisticsResult(TypedDict):
    """Statistics by interface and role."""

    interfaces: dict[InterfaceName, dict[Role, PortStatistics]]


def _read_stats(lines: list[str]) -> PortStatistics:
    stats: dict[str, int | str] = {}
    for line in lines:
        if SEPARATOR_DASH_RE.fullmatch(line):
            continue
        pos = 0
        while pos < len(line):
            pair = _PAIR.match(line, pos)
            if not pair or _FIELDS.get(pair[1]) not in PortStatistics.__annotations__:
                raise ValueError(f"Unexpected dot1x statistic: {line}")
            pos = pair.end()
            key, value = _FIELDS[pair[1]], pair[2]
            if not has_value(value):
                continue
            if key != "last_rx_src_mac" and not value.isdecimal():
                raise ValueError(f"Invalid dot1x counter: {line}")
            add(stats, key, value if key == "last_rx_src_mac" else int(value), line)
    if not stats:
        raise ValueError("No port statistics")
    return cast(PortStatistics, stats)


@register(
    OS.CISCO_IOSXE,
    rf"show dot1x interface (?P<interface>{INTERFACE_ARGUMENT}) statistics",
    doc_template="show dot1x interface <interface> statistics",
)
class ShowDot1xInterfaceStatisticsParser(
    BaseParser[
        ShowDot1xInterfaceStatisticsResult,
        "ShowDot1xInterfaceStatisticsResultWithNulls",
    ]
):
    """Parse 'show dot1x interface statistics'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDot1xInterfaceStatisticsResult:
        """Keep authenticator and supplicant counters separate."""
        result: ShowDot1xInterfaceStatisticsResult = {"interfaces": {}}
        for header, rows in blocks(cli_lines(output), _HEADER):
            interface = canonical_interface_name(header[2], os=OS.CISCO_IOSXE)
            roles = result["interfaces"].setdefault(interface, {})
            add(roles, header[1], _read_stats(rows), header[0])
        if not result["interfaces"]:
            raise ValueError("No dot1x port statistics")
        return result
