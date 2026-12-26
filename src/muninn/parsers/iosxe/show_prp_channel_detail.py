"""Parse IOS-XE 'show prp channel detail' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME, SEPARATOR_DASH
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._columns import NUMBER
from ._security import Lines
from ._timing import add, blocks, interface, lines, present

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_prp_channel_detail import (
        ShowPrpChannelDetailResultWithNulls,
    )


class PrpMember(TypedDict):
    """Member position, logical location, and status."""

    member_number: int
    logical_slot_port: NotRequired[str]
    port_state: NotRequired[str]
    protocol: NotRequired[str]


class PrpChannel(TypedDict, total=False):
    """PRP channel parameters and member ports."""

    layer_type: str
    ports: int
    max_ports: int
    port_state: str
    protocol: str
    interfaces: dict[InterfaceName, PrpMember]


class ShowPrpChannelDetailResult(TypedDict):
    """PRP channels by name."""

    channels: dict[InterfaceName, PrpChannel]


def _members(rows: Lines) -> dict[str, PrpMember]:
    members: dict[str, PrpMember] = {}
    while rows.rows:
        row = rows.expect(rf"(\d+)\) Port:\s*({INTERFACE_NAME})")
        member = PrpMember(member_number=int(row[1]))
        if detail := rows.take(r"Logical slot/port =\s*(.*?)\s*Port state =\s*(.*)"):
            if present(detail[1]):
                member["logical_slot_port"] = detail[1]
            if present(detail[2]):
                member["port_state"] = detail[2]
        if protocol := rows.value(r"Protocol = (.+)"):
            member["protocol"] = protocol
        add(members, interface(row[2]), member, row[0])
    if not members:
        raise ValueError("Missing PRP members")
    return members


def _channel(body: list[str]) -> PrpChannel:
    rows = Lines("\n".join(body))
    rows.expect(SEPARATOR_DASH)
    entry = PrpChannel()
    if layer := rows.value(r"Layer type = (.+)"):
        entry["layer_type"] = layer
    if counts := rows.take(rf"Ports:\s*({NUMBER})\s+Maxports = ({NUMBER})"):
        if present(counts[1]):
            entry["ports"] = int(counts[1])
        if present(counts[2]):
            entry["max_ports"] = int(counts[2])
    if state := rows.value(r"Port state = prp-channel is (.+)"):
        entry["port_state"] = state
    if protocol := rows.value(r"Protocol = (.+)"):
        entry["protocol"] = protocol
    if rows.take("Ports in the group:"):
        entry["interfaces"] = _members(rows)
    rows.finish()
    if not entry:
        raise ValueError("Missing PRP channel details")
    return entry


@register(OS.CISCO_IOSXE, "show prp channel detail")
class ShowPrpChannelDetailParser(
    BaseParser[ShowPrpChannelDetailResult, "ShowPrpChannelDetailResultWithNulls"]
):
    """Parse show prp channel detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPrpChannelDetailResult:
        """Read the CLI output."""
        channels: dict[str, PrpChannel] = {}
        for header, body in blocks(
            lines(output, cls.command), rf"PRP-channel:\s*({INTERFACE_NAME})"
        ):
            add(channels, interface(header[1]), _channel(body), header[0])
        if not channels:
            raise ValueError("Missing PRP channels")
        return {"channels": channels}
