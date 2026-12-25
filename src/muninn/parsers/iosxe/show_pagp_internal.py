"""Parse IOS-XE 'show pagp internal' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._lag import ChannelGroup, cells, columns, group_table, seconds
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pagp_internal import ShowPagpInternalResultWithNulls


class PagpInternal(TypedDict, total=False):
    """PAgP state, timers, and learning settings on one port."""

    flags: str
    state: str
    timers: str
    hello_interval_seconds: int | str
    partner_count: int
    priority: int
    learning_method: str
    group_ifindex: int


def _internal(line: str, header: str) -> PagpInternal:
    values = cells(line, header)[1:]
    return cast(
        PagpInternal,
        columns(
            line,
            values,
            {
                "flags": str,
                "state": str,
                "timers": str,
                "hello_interval_seconds": seconds,
                "partner_count": int,
                "priority": int,
                "learning_method": str,
                "group_ifindex": int,
            },
        ),
    )


class ShowPagpInternalResult(TypedDict):
    """PAgP ports by channel group and interface."""

    channel_groups: dict[ChannelGroup, dict[InterfaceName, PagpInternal]]


@register(OS.CISCO_IOSXE, "show pagp internal")
class ShowPagpInternalParser(
    BaseParser[ShowPagpInternalResult, "ShowPagpInternalResultWithNulls"]
):
    """Parse 'show pagp internal'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowPagpInternalResult:
        """Read the ports in each channel group."""
        return {
            "channel_groups": group_table(
                output,
                r"Channel group (\d+)",
                {
                    "Hello Partner PAgP Learning Group",
                    "Port Flags State Timers Interval Count Priority Method Ifindex",
                },
                _internal,
            )
        }
