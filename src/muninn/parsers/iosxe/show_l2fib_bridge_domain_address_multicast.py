"""Parse IOS-XE 'show l2fib bridge-domain address multicast' output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import Fields, add, interface, present
from muninn.parsers.iosxe._l2fib import (
    OutputList,
    PathListId,
    PathListPort,
    entries,
    fib_lines,
    fields,
    output_list,
    path_port,
)
from muninn.parsers.iosxe._mpls import NUMBER
from muninn.registry import register
from muninn.schema import GroupAddress, SourceAddress
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2fib_bridge_domain_address_multicast import (
        ShowL2fibBridgeDomainAddressMulticastResultWithNulls,
    )


class Receiver(TypedDict):
    """Receiver port and its producer."""

    path_list: PathListPort
    epoch: NotRequired[int]
    producer: NotRequired[str]


class MulticastEntry(TypedDict):
    """Multicast adjacency and receiver ports."""

    reference_count: NotRequired[int]
    epoch: NotRequired[int]
    source_port: NotRequired[str]
    flags: NotRequired[str]
    receiver_ports: NotRequired[dict[PathListId, Receiver]]
    adjacency: NotRequired[OutputList]


class ShowL2fibBridgeDomainAddressMulticastResult(TypedDict):
    """Multicast addresses by group and source."""

    groups: dict[GroupAddress, dict[SourceAddress, MulticastEntry]]


_FIELDS: Fields = {
    "Reference Count": ("reference_count", int),
    "Epoch": ("epoch", int),
    "Source Port": ("source_port", interface),
    "Flags": ("flags", str),
    "Adjacency": ("adjacency", output_list),
}


def _receiver(ports: dict[str, Receiver], row: str) -> None:
    match = re.fullmatch(rf"(.+?)\s*, Epoch: {NUMBER}, Producer: (.+)", row)
    if not match:
        raise ValueError(f"Invalid receiver: {row}")
    try:
        key, port = path_port(match[1])
    except ValueError as exc:
        raise ValueError(f"Invalid receiver: {row}") from exc
    entry = Receiver(path_list=port)
    if match[2]:
        entry["epoch"] = int(match[2])
    if present(match[3]):
        entry["producer"] = match[3]
    add(ports, key, entry, row)


@register(
    OS.CISCO_IOSXE,
    r"show l2fib bridge-domain (?P<bridge_domain>\d+) address multicast "
    r"(?:(?P<source>[a-f0-9:.*]+) )?(?P<group>[a-f0-9:.*]+(?:/\d+)?)",
    doc_template=(
        "show l2fib bridge-domain <bridge-domain> address multicast [<source>] <group>"
    ),
)
class ShowL2fibBridgeDomainAddressMulticastParser(
    BaseParser[
        ShowL2fibBridgeDomainAddressMulticastResult,
        "ShowL2fibBridgeDomainAddressMulticastResultWithNulls",
    ]
):
    """Parse multicast forwarding details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2fibBridgeDomainAddressMulticastResult:
        """Read multicast forwarding details."""
        result = ShowL2fibBridgeDomainAddressMulticastResult(groups={})
        for source, body in entries(fib_lines(output), "Source", r"\S+"):
            if not body or not (match := re.fullmatch(r"Group\s*:\s*(\S+)", body[0])):
                raise ValueError(f"Missing group for {source}: {body}")
            values, receivers = fields(body[1:], _FIELDS, "Receiver Ports(s)")
            ports: dict[str, Receiver] = {}
            for row in receivers:
                _receiver(ports, row)
            entry = cast(MulticastEntry, values)
            if ports:
                entry["receiver_ports"] = ports
            add(result["groups"].setdefault(match[1], {}), source, entry, body[0])
        return result
