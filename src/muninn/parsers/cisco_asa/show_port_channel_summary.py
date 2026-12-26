"""Parse Cisco ASA ``show port-channel summary``."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._fields import CELL, add, reported, sparse_row
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_asa.show_port_channel_summary import (
        ShowPortChannelSummaryResultWithNulls,
    )


class ChannelGroup(TypedDict):
    """Channel and member flags as printed in parentheses."""

    port_channel: str
    flags: str
    protocol: NotRequired[str]
    span_cluster: NotRequired[str]
    ports: NotRequired[dict[InterfaceName, str]]


class ShowPortChannelSummaryResult(TypedDict):
    """Channel groups and the reported number in use."""

    channel_groups_in_use: int
    groups: dict[Annotated[str, SchemaDoc("Channel group number.")], ChannelGroup]


_PORT = r"([^\s()]+)\(([^()]+)\)"
_ROW = re.compile(rf"(\d+)\s+{_PORT}\s+({CELL})\s+({CELL})(?:\s+(.+))?")


def _group(line: str) -> tuple[str, ChannelGroup]:
    if not (m := _ROW.fullmatch(line)) or "(" in m[4] + m[5]:
        raise ValueError(f"Invalid channel group: {line}")
    entry = ChannelGroup(
        port_channel=canonical_interface_name(m[2], os=OS.CISCO_ASA), flags=m[3]
    )
    if not is_unset(m[4]):
        entry["protocol"] = m[4]
    if not is_unset(m[5]):
        entry["span_cluster"] = m[5]
    if reported(m[6]):
        ports = entry["ports"] = {}
        for token in m[6].split():
            if not (member := re.fullmatch(_PORT, token)):
                raise ValueError(f"Invalid channel port: {line}")
            add(
                ports,
                canonical_interface_name(member[1], os=OS.CISCO_ASA),
                member[2],
                line,
            )
    return m[1], entry


def _rows(output: str) -> list[str]:
    lines: list[str] = []
    for raw in cli_lines(output, aligned=True):
        line = raw.strip()
        if lines and raw[0].isspace() and re.fullmatch(_PORT, line.split()[0]):
            lines[-1] += " " + line
        else:
            lines.append(line)
    return lines


@register(OS.CISCO_ASA, "show port-channel summary")
class ShowPortChannelSummaryParser(
    BaseParser[ShowPortChannelSummaryResult, "ShowPortChannelSummaryResultWithNulls"]
):
    """Parser for Cisco ASA ``show port-channel summary``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPortChannelSummaryResult:
        """Parse ``show port-channel summary`` CLI output."""
        result = None
        gaps = ()
        for line in _rows(output):
            if line.split() == "Group Port-channel Protocol Span-cluster Ports".split():
                gaps = tuple(
                    line.index(key) - 1 for key in ("Protocol", "Span-cluster", "Ports")
                )
                continue
            if result is None and re.fullmatch(r"(?:Flags:\s+)?\S - .+", line):
                continue
            if result is None and (
                m := re.fullmatch(r"Number of channel-groups in use: (\d+)", line)
            ):
                result = ShowPortChannelSummaryResult(
                    channel_groups_in_use=int(m[1]), groups={}
                )
            elif re.fullmatch(r"-+(?:\+-+){4}", line):
                continue
            elif result is not None:
                group, entry = _group(sparse_row(line, gaps))
                add(result["groups"], group, entry, line)
            else:
                raise ValueError(f"Unexpected summary row: {line}")
        if not result or not result["groups"]:
            raise ValueError("Missing channel groups")
        return result
