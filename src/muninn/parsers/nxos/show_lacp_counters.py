"""Parse NX-OS 'show lacp counters' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines, port_cells
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_lacp_counters import ShowLacpCountersResultWithNulls


class LacpCounters(TypedDict, total=False):
    """LACP and marker traffic for a member port."""

    lacpdus_sent: int
    lacpdus_received: int
    markers_received: int
    marker_responses_sent: int
    lacpdu_errors: int


class ShowLacpCountersResult(TypedDict):
    """Member port counters by port-channel."""

    port_channels: dict[InterfaceName, dict[InterfaceName, LacpCounters]]


_HEADERS = {
    "NOTE: Clear lacp counters to get accurate statistics",
    "LACPDUs Markers/Resp LACPDUs",
    "Port Sent Recv Recv Sent Pkts Err",
}


@register(OS.CISCO_NXOS, "show lacp counters")
class ShowLacpCountersParser(
    BaseParser[ShowLacpCountersResult, "ShowLacpCountersResultWithNulls"]
):
    """Parse 'show lacp counters'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.LAG}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLacpCountersResult:
        """Read the CLI output."""
        channels: dict[str, dict[str, LacpCounters]] = {}
        members: dict[str, LacpCounters] | None = None
        for line in lines(output, r"show lacp counters"):
            if " ".join(line.split()) in _HEADERS:
                continue
            if re.fullmatch(r"port-channel\d+", line):
                members = {}
                insert(
                    channels,
                    canonical_interface_name(line, os=OS.CISCO_NXOS),
                    members,
                    line,
                )
                continue
            if members is None:
                raise ValueError(f"Invalid LACP counters: {line}")
            # Sent, Recv, marker Recv, response Sent, and Pkts Err.
            name, cells = port_cells(line, (19, 40, 63, 70, 75))
            entry = cast(
                LacpCounters, counts(tuple(LacpCounters.__annotations__), cells, line)
            )
            insert(members, name, entry, line)
        if not channels or not any(channels.values()):
            raise ValueError("Missing LACP member counters")
        return {"port_channels": channels}
