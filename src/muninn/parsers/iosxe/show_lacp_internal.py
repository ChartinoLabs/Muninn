"""Parse IOS-XE 'show lacp internal' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._lag import (
    LOCAL_HEADERS,
    ChannelGroup,
    LacpLocal,
    group_table,
    local_info,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lacp_internal import ShowLacpInternalResultWithNulls


class ShowLacpInternalResult(TypedDict):
    """LACP ports by channel group and interface."""

    channel_groups: dict[ChannelGroup, dict[InterfaceName, LacpLocal]]


@register(OS.CISCO_IOSXE, "show lacp internal")
class ShowLacpInternalParser(
    BaseParser[ShowLacpInternalResult, "ShowLacpInternalResultWithNulls"]
):
    """Parse 'show lacp internal'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowLacpInternalResult:
        """Read the ports in each channel group."""
        return {
            "channel_groups": group_table(
                output, r"Channel group (\d+)", LOCAL_HEADERS, local_info
            )
        }
