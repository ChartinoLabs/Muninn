"""Parse IOS-XE show dot1x all statistics output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CpuLoad, cpu_load
from muninn.parsers.iosxe._security import Lines, is_reported
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_dot1x_all_statistics import (
        ShowDot1xAllStatisticsResultWithNulls,
    )

Role = Annotated[str, SchemaDoc("Port role in the statistics heading.")]


class PortStatistics(TypedDict):
    """Receive and transmit counters and the most recent source."""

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


class ShowDot1xAllStatisticsResult(TypedDict):
    """Port statistics by interface and role."""

    load: NotRequired[CpuLoad]
    time_source: NotRequired[str]
    interfaces: dict[InterfaceName, dict[Role, PortStatistics]]


_FIELDS = {
    "RxStart": "rx_start",
    "RxLogoff": "rx_logoff",
    "RxResp": "rx_resp",
    "RxRespID": "rx_resp_id",
    "RxReq": "rx_req",
    "RxInvalid": "rx_invalid",
    "RxLenErr": "rx_len_err",
    "RxTotal": "rx_total",
    "TxStart": "tx_start",
    "TxLogoff": "tx_logoff",
    "TxResp": "tx_resp",
    "TxReq": "tx_req",
    "TxReqID": "tx_req_id",
    "TxTotal": "tx_total",
    "RxVersion": "rx_version",
    "LastRxSrcMAC": "last_rx_src_mac",
}
_PAIR = re.compile(r"(\w+)\s*=\s*(not set|not applicable|\S+)(?:\s+|$)")


def _statistics(lines: Lines) -> PortStatistics:
    lines.expect("-+")
    counters: dict[str, str | int] = {}
    seen: set[str] = set()
    while line := lines.take(r"(?!Dot1x ).+"):
        row = line[0]
        pos = 0
        while pos < len(row):
            match = _PAIR.match(row, pos)
            if not match or match[1] not in _FIELDS:
                raise ValueError(f"Invalid counter: {row}")
            pos = match.end()
            field = _FIELDS[match[1]]
            if field in seen:
                raise ValueError(f"Duplicate counter: {row}")
            seen.add(field)
            if is_reported(match[2]):
                counters[field] = _value(field, match[2], row)
    if not counters:
        raise ValueError(f"Missing port statistics: {lines.next_line}")
    return cast(PortStatistics, counters)


def _value(field: str, value: str, row: str) -> str | int:
    if field == "last_rx_src_mac":
        if MAC_ADDRESS_RE.fullmatch(value):
            return value
    elif value.isdecimal():
        return int(value)
    raise ValueError(f"Invalid port statistic: {row}")


@register(OS.CISCO_IOSXE, "show dot1x all statistics")
class ShowDot1xAllStatisticsParser(
    BaseParser[ShowDot1xAllStatisticsResult, "ShowDot1xAllStatisticsResultWithNulls"]
):
    """Parse show dot1x all statistics on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDot1xAllStatisticsResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        result = ShowDot1xAllStatisticsResult(interfaces={})
        if header := lines.take("Load for (.+)"):
            load = cpu_load(header[1])
            if not load:
                raise ValueError(f"Invalid load: {header[0]}")
            result["load"] = load
        if source := lines.value("Time source is (.+)"):
            result["time_source"] = source
        while lines.next_line:
            port = lines.expect(rf"Dot1x (\S+) Port Statistics for ({INTERFACE_NAME})")
            interface = canonical_interface_name(port[2], os=OS.CISCO_IOSXE)
            roles = result["interfaces"].setdefault(interface, {})
            if port[1] in roles:
                raise ValueError(f"Duplicate port statistics: {port[0]}")
            roles[port[1]] = _statistics(lines)
        if not result["interfaces"]:
            raise ValueError("No dot1x port statistics")
        return result
