"""Parse IOS-XE 'show ethernet ring g8032 port status' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._timing import Fields, add, blocks, counts, interface, lines, present, read_field
from .show_ethernet_ring_brief import InstanceId, RingName

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ethernet_ring_g8032_port_status import (
        ShowEthernetRingG8032PortStatusResultWithNulls,
    )


class PortStatus(TypedDict):
    """VLAN lists, request and acknowledgment counts, and instance states."""

    block_vlan_list: NotRequired[str]
    unblock_vlan_list: NotRequired[str]
    req: NotRequired[int]
    ack: NotRequired[int]
    instances: NotRequired[dict[InstanceId, str]]


class ShowEthernetRingG8032PortStatusResult(TypedDict):
    """G.8032 status by port and ring name."""

    interfaces: dict[InterfaceName, dict[RingName, PortStatus]]


_FIELDS: Fields = {
    "Block vlan list": ("block_vlan_list", str),
    "Unblock vlan list": ("unblock_vlan_list", str),
}


def _status(rows: list[str]) -> PortStatus:
    entry: dict[str, object] = {}
    instances: dict[str, str] = {}
    for line in rows:
        if match := re.fullmatch(r"Instance (\d+) is in (.+) state", line):
            if present(match[2]):
                add(instances, match[1], match[2], line)
        elif match := re.fullmatch(r"REQ/ACK:\s*(.+)", line):
            try:
                req, ack = counts(match[1])
            except ValueError as exc:
                raise ValueError(f"Invalid ring counters: {line}") from exc
            if req is not None:
                add(entry, "req", req, line)
            if ack is not None:
                add(entry, "ack", ack, line)
        else:
            read_field(entry, _FIELDS, line)
    if instances:
        entry["instances"] = instances
    if not entry:
        raise ValueError("Missing ring port status")
    return cast(PortStatus, entry)


@register(
    OS.CISCO_IOSXE,
    "show ethernet ring g8032 port status interface "
    rf"(?P<interface>(?!.*\|){INTERFACE_ARGUMENT})",
    doc_template="show ethernet ring g8032 port status interface <interface>",
)
@register(OS.CISCO_IOSXE, "show ethernet ring g8032 port status")
class ShowEthernetRingG8032PortStatusParser(
    BaseParser[
        ShowEthernetRingG8032PortStatusResult,
        "ShowEthernetRingG8032PortStatusResultWithNulls",
    ]
):
    """Parse show ethernet ring g8032 port status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.REDUNDANCY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEthernetRingG8032PortStatusResult:
        """Read the reported ethernet ring g8032 port status data."""
        ports: dict[str, dict[str, PortStatus]] = {}
        command = (
            rf"show ethernet ring g8032 port status(?: interface {INTERFACE_ARGUMENT})?"
        )
        for port, body in blocks(
            lines(output, command), rf"Port:\s*({INTERFACE_NAME})"
        ):
            if not body:
                raise ValueError(f"Missing ring for {port[0]}")
            rings = ports.setdefault(interface(port[1]), {})
            for ring, rows in blocks(body, r"Ring:\s*(\S+)"):
                if not present(ring[1]):
                    raise ValueError(f"Missing ring name: {ring[0]}")
                add(rings, ring[1], _status(rows), ring[0])
        if not ports:
            raise ValueError("Missing ring ports")
        return {"interfaces": ports}
