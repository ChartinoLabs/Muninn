"""Parse IOS-XE 'show pagp neighbor' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._lag import (
    ChannelGroup,
    cells,
    columns,
    group_table,
    interface,
    present,
    seconds,
)
from muninn.patterns import MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import LocalInterface
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_pagp_neighbor import ShowPagpNeighborResultWithNulls


class PagpNeighbor(TypedDict, total=False):
    """Partner information on one local port."""

    name: str
    device_id: str
    port: str
    age_seconds: int | str
    flags: str
    group_capability: str


def _neighbor(line: str, header: str) -> PagpNeighbor:
    parts = cells(line, header)[1:]
    if len(parts) != 6 or (
        present(parts[1]) and not MAC_ADDRESS_RE.fullmatch(parts[1])
    ):
        raise ValueError(f"Invalid PAgP neighbor: {line}")
    return cast(
        PagpNeighbor,
        columns(
            line,
            parts,
            {
                "name": str,
                "device_id": str,
                "port": interface,
                "age_seconds": seconds,
                "flags": str,
                "group_capability": str,
            },
        ),
    )


class ShowPagpNeighborResult(TypedDict):
    """PAgP ports by channel group and interface."""

    channel_groups: dict[ChannelGroup, dict[LocalInterface, PagpNeighbor]]


@register(OS.CISCO_IOSXE, "show pagp neighbor")
class ShowPagpNeighborParser(
    BaseParser[ShowPagpNeighborResult, "ShowPagpNeighborResultWithNulls"]
):
    """Parse 'show pagp neighbor'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowPagpNeighborResult:
        """Read the ports in each channel group."""
        return {
            "channel_groups": group_table(
                output,
                r"Channel group (\d+) neighbors",
                {
                    "Partner Partner Partner Partner Group",
                    "Port Name Device ID Port Age Flags Cap.",
                },
                _neighbor,
            )
        }
