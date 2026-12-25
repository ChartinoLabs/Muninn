"""Parse IOS-XE 'show pagp counters' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._lag import ChannelGroup, cells, columns, group_table
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pagp_counters import ShowPagpCountersResultWithNulls


class PagpCounters(TypedDict, total=False):
    """PAgP statistics for one port."""

    information_sent: int
    information_received: int
    flush_sent: int
    flush_received: int
    pagp_error_packets: int


def _counters(line: str, header: str) -> PagpCounters:
    return cast(
        PagpCounters,
        columns(
            line,
            cells(line, header)[1:],
            {
                "information_sent": int,
                "information_received": int,
                "flush_sent": int,
                "flush_received": int,
                "pagp_error_packets": int,
            },
        ),
    )


class ShowPagpCountersResult(TypedDict):
    """PAgP ports by channel group and interface."""

    channel_groups: dict[ChannelGroup, dict[InterfaceName, PagpCounters]]


@register(OS.CISCO_IOSXE, "show pagp counters")
class ShowPagpCountersParser(
    BaseParser[ShowPagpCountersResult, "ShowPagpCountersResultWithNulls"]
):
    """Parse 'show pagp counters'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowPagpCountersResult:
        """Read the ports in each channel group."""
        return {
            "channel_groups": group_table(
                output,
                r"Channel group: (\d+)",
                {"Information Flush PAgP", "Port Sent Recv Sent Recv Err Pkts"},
                _counters,
            )
        }
