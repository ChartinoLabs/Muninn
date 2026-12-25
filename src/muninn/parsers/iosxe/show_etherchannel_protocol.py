"""Parse IOS-XE 'show etherchannel protocol' output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._lag import ChannelGroup, lag_lines, present
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_etherchannel_protocol import (
        ShowEtherchannelProtocolResultWithNulls,
    )


class GroupProtocol(TypedDict, total=False):
    """Negotiation protocol or explicitly reported static mode."""

    protocol: str
    mode: str


class ShowEtherchannelProtocolResult(TypedDict):
    """Protocol settings by channel group."""

    channel_groups: dict[ChannelGroup, GroupProtocol]


def _protocol(line: str) -> GroupProtocol:
    match = re.fullmatch(r"Protocol:\s+(?:-\s+)?(.+)", line)
    if not match:
        raise ValueError(f"Invalid EtherChannel protocol: {line}")
    entry = GroupProtocol()
    if mode := re.fullmatch(r"\(Mode (.+)\)", match[1]):
        if present(mode[1]):
            entry["mode"] = mode[1]
    elif present(match[1]):
        entry["protocol"] = match[1]
    return entry


@register(OS.CISCO_IOSXE, "show etherchannel protocol")
class ShowEtherchannelProtocolParser(
    BaseParser[
        ShowEtherchannelProtocolResult, "ShowEtherchannelProtocolResultWithNulls"
    ]
):
    """Parse 'show etherchannel protocol'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowEtherchannelProtocolResult:
        """Read one protocol or static mode per group."""
        lines = lag_lines(output)
        if lines and lines[0] == "Channel-group listing:":
            lines.pop(0)
        groups: dict[str, GroupProtocol] = {}
        for header, body in blocks(lines, r"Group:\s+(\d+)"):
            if len(body) != 1:
                raise ValueError(f"Expected one protocol for {header[0]}: {body}")
            add(groups, header[1], _protocol(body[0]), header[0])
        if not groups:
            raise ValueError("Missing EtherChannel groups")
        return {"channel_groups": groups}
