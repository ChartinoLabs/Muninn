"""Parse IOS-XE 'show etherchannel <group> port-channel' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._etherchannel import PortChannel, port_channels
from muninn.parsers.iosxe._lag import lag_lines
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_etherchannel_port_channel import (
        ShowEtherchannelPortChannelResultWithNulls,
    )


class ShowEtherchannelPortChannelResult(TypedDict):
    """Port-channels keyed by interface name."""

    port_channels: dict[InterfaceName, PortChannel]


@register(
    OS.CISCO_IOSXE,
    r"show etherchannel (?P<group>\d+) port-channel",
    doc_template="show etherchannel <group> port-channel",
)
class ShowEtherchannelPortChannelParser(
    BaseParser[
        ShowEtherchannelPortChannelResult, "ShowEtherchannelPortChannelResultWithNulls"
    ]
):
    """Parse 'show etherchannel <group> port-channel'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowEtherchannelPortChannelResult:
        """Read all port-channels in the group."""
        lines = lag_lines(output)
        if lines and lines[0] == "Port-channels in the group:":
            lines.pop(0)
        return {"port_channels": port_channels(lines)}
