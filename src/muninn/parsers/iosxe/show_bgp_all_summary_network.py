"""Parse IOS-XE 'show bgp * all summary' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import cli_lines, number_fields
from ._security import NUMBER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_all_summary_network import (
        ShowBgpAllSummaryNetworkResultWithNulls,
    )


class NetworkEntries(TypedDict, total=False):
    """Network memory counters."""

    count: int
    bytes: int


class MemoryInfo(TypedDict):
    """Memory used by the network table."""

    network_entries: NetworkEntries


class ShowBgpAllSummaryNetworkResult(TypedDict):
    """Network counters in the wildcard summary."""

    memory: MemoryInfo
    peak_networks: NotRequired[int]
    peak_time: NotRequired[str]
    peak_age: NotRequired[str]


@register(OS.CISCO_IOSXE, "show bgp * all summary")
class ShowBgpAllSummaryNetworkParser(
    BaseParser[
        ShowBgpAllSummaryNetworkResult, "ShowBgpAllSummaryNetworkResultWithNulls"
    ]
):
    """Read BGP network memory usage and the reported peak."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpAllSummaryNetworkResult:
        """Read BGP network memory usage and the reported peak."""
        lines = Lines("\n".join(cli_lines(output)))
        entries = lines.expect(
            rf"{NUMBER} network entries using {NUMBER} bytes of memory"
        )
        result = ShowBgpAllSummaryNetworkResult(
            memory={
                "network_entries": cast(
                    NetworkEntries, number_fields(entries, "count", "bytes")
                )
            }
        )
        if peak := lines.take(rf"{NUMBER} networks peaked at (.+) \((\S+) ago\)"):
            if peak[1]:
                result["peak_networks"] = int(peak[1])
            result["peak_time"] = peak[2]
            result["peak_age"] = peak[3]
        lines.finish()
        return result
