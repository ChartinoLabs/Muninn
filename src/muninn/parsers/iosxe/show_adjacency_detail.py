"""Parse IOS-XE 'show adjacency detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import PLACEHOLDER, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_adjacency_detail import AdjacencyResultWithNulls

NextHopAddress = Annotated[str, SchemaDoc("Next-hop address.")]


class AdjacencyDetail(TypedDict):
    """Forwarding and encapsulation details."""

    protocol: str
    reference_count: int
    connection_id: NotRequired[int]
    packets: NotRequired[int]
    bytes: NotRequired[int]
    epoch: NotRequired[int]
    sev_epoch: NotRequired[int]
    encap_length_bytes: NotRequired[int]
    encapsulation: NotRequired[str]
    destination_offset_bytes: NotRequired[int]
    destination_length_bytes: NotRequired[int]
    link_type: NotRequired[str]
    source: NotRequired[str]
    next_protocol: NotRequired[str]
    next_interface: NotRequired[str]
    next_address: NotRequired[str]


class AdjacencyResult(TypedDict):
    """Adjacencies by next-hop address and interface."""

    adjacencies: dict[NextHopAddress, dict[InterfaceName, AdjacencyDetail]]


_HEADER = re.compile(rf"(\S+)\s+({INTERFACE_NAME})\s+(\S+)\((\d+)\)")
_NEXT = re.compile(r"(\S+) adj out of (\S+), addr (\S+)")


def _traffic(line: str, entry: AdjacencyDetail) -> None:
    packets, byte_count = line.split(" packets, ")
    if has_value(packets):
        entry["packets"] = int(packets)
    if has_value(value := byte_count.removesuffix(" bytes")):
        entry["bytes"] = int(value)


def _details(line: str, entry: AdjacencyDetail) -> None:
    if line.startswith("connectionid "):
        entry["connection_id"] = int(line.split()[-1])
    elif line.startswith("epoch "):
        entry["epoch"] = int(line.split()[-1])
    elif line.startswith("sourced in sev-epoch "):
        entry["sev_epoch"] = int(line.split()[-1])
    elif line.startswith("Encap length "):
        entry["encap_length_bytes"] = int(line.split()[-1])
    elif re.fullmatch(r"[A-Fa-f0-9]{2,32}", line):
        entry["encapsulation"] = entry.get("encapsulation", "") + line
    elif line.startswith("L2 destination address byte offset "):
        entry["destination_offset_bytes"] = int(line.split()[-1])
    elif line.startswith("L2 destination address byte length "):
        entry["destination_length_bytes"] = int(line.split()[-1])
    elif line.startswith("Link-type after encap: "):
        entry["link_type"] = line.removeprefix("Link-type after encap: ")
    elif (
        "source" not in entry
        and "encapsulation" in entry
        and re.fullmatch(
            r"(?:IPv6 ND|Tun endpt|VXLAN Transport tunnel|[A-Za-z][\w-]*)", line
        )
        and line.lower() not in {"none", "n/a"}
    ):
        entry["source"] = line


def _validate(entry: AdjacencyDetail) -> None:
    if (
        "encap_length_bytes" in entry
        and len(entry.get("encapsulation", "")) != 2 * entry["encap_length_bytes"]
    ):
        raise ValueError("Incomplete adjacency encapsulation")


@register(
    OS.CISCO_IOSXE,
    r"show adjacency vlan (?P<vlan>\d+) (?P<prefix>[^\s|]+)"
    r" link (?P<protocol>[^\s|]+) detail",
    doc_template="show adjacency vlan <vlan> <prefix> link <protocol> detail",
)
@register(OS.CISCO_IOSXE, "show adjacency detail")
class ShowAdjacencyDetailParser(
    BaseParser[AdjacencyResult, "AdjacencyResultWithNulls"]
):
    """Parse detailed adjacencies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> AdjacencyResult:
        """Read adjacency blocks and next chain elements."""
        adjacencies: dict[str, dict[str, AdjacencyDetail]] = {}
        entry: AdjacencyDetail | None = None
        for raw in output.splitlines():
            line = raw.strip()
            if m := _HEADER.fullmatch(line):
                if entry is not None:
                    _validate(entry)
                entry = {"protocol": m[1], "reference_count": int(m[4])}
                name = canonical_interface_name(m[2], os=OS.CISCO_IOSXE)
                adjacencies.setdefault(m[3], {})[name] = entry
            elif entry is not None and (m := _NEXT.fullmatch(line)):
                entry["next_protocol"] = m[1]
                entry["next_interface"] = canonical_interface_name(
                    m[2], os=OS.CISCO_IOSXE
                )
                entry["next_address"] = m[3]
            elif re.match(
                rf"\S+\s+(?:{INTERFACE_NAME}\s+[\dA-Fa-f:.]+|adj out of )", line
            ):
                raise ValueError(f"Malformed adjacency: {line}")
            elif entry is not None and re.match(r"\S+ packets,", line):
                _traffic(line, entry)
            elif entry is not None and not re.fullmatch(
                rf"(?:connectionid|epoch|sourced in sev-epoch|Encap length|"
                rf"L2 destination address byte (?:offset|length)) +{PLACEHOLDER}",
                line,
            ):
                _details(line, entry)
        if entry is None:
            raise ValueError("No adjacency details")
        _validate(entry)
        return {"adjacencies": adjacencies}
