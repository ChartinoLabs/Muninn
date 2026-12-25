"""Parse NX-OS 'show dot1x all statistics' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._fields import add_field, field_value, interface_blocks
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_dot1x_all_statistics import (
        ShowDot1xAllStatisticsResultWithNulls,
    )


class Dot1xCounters(TypedDict, total=False):
    """Authenticator port counters and most recent source."""

    rx_start: int
    rx_logoff: int
    rx_resp: int
    rx_resp_id: int
    rx_invalid: int
    rx_len_err: int
    rx_total: int
    tx_req: int
    tx_req_id: int
    tx_total: int
    rx_version: int
    last_rx_src_mac: str


class ShowDot1xAllStatisticsResult(TypedDict):
    """Authenticator statistics by port."""

    interfaces: dict[InterfaceName, Dot1xCounters]


def _counters(block: list[str]) -> Dot1xCounters:
    data: dict[str, object] = {}
    for line in block:
        for pair in re.split(r"\s+(?=\w+\s*=)", line):
            label, value = field_value(pair, "=")
            field = re.sub(r"(?<=[a-z])(?=[A-Z])", "_", label).lower()
            add_field(data, Dot1xCounters, field, value, line)
    if not data:
        raise ValueError("Missing dot1x counters")
    return cast(Dot1xCounters, data)


@register(OS.CISCO_NXOS, "show dot1x all statistics")
class ShowDot1xAllStatisticsParser(
    BaseParser[ShowDot1xAllStatisticsResult, "ShowDot1xAllStatisticsResultWithNulls"]
):
    """Parse 'show dot1x all statistics'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.AAA, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowDot1xAllStatisticsResult:
        """Read the CLI output."""
        interfaces: dict[str, Dot1xCounters] = {}
        for name, block in interface_blocks(
            lines(output, "show dot1x all statistics"),
            r"Dot1x Authenticator Port Statistics for (\S+)",
        ):
            insert(interfaces, name, _counters(block), name)
        return {"interfaces": interfaces}
