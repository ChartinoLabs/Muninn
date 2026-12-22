"""Parse IOS-XR `show ipv6 neighbors detail`."""

from collections.abc import Iterator
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import InterfaceName, LocalInterface, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ipv6_neighbors_detail import (
        ShowIpv6NeighborsDetailResultWithNulls,
    )

NodeLocation = Annotated[str, SchemaDoc("Node location.")]


class Neighbor(TypedDict):
    """IPv6 neighbor details."""

    state: str
    age: NotRequired[int | str]
    link_layer_address: NotRequired[str]
    static: NotRequired[str]
    dynamic: NotRequired[str]
    sync: NotRequired[str]
    serg_flags: NotRequired[str]


class ShowIpv6NeighborsDetailResult(TypedDict):
    """Neighbors by address, interface and location."""

    neighbors: NotRequired[
        dict[NeighborAddress, dict[LocalInterface, dict[NodeLocation, Neighbor]]]
    ]
    multicast_adjacencies: NotRequired[
        dict[InterfaceName, dict[NodeLocation, Neighbor]]
    ]


def _entry(fields: list[str]) -> tuple[str, str, Neighbor]:
    age, mac, state, name, location, static, dynamic, sync, flags = fields
    entry = Neighbor(state=state)
    if age not in {"-", "N/A", "None"}:
        entry["age"] = int(age) if age.isdecimal() else age
    if mac not in {"-", "N/A", "None"}:
        if not MAC_ADDRESS_RE.fullmatch(mac):
            raise ValueError(f"Invalid neighbor MAC: {mac}")
        entry["link_layer_address"] = mac
    if static not in {"-", "N/A", "None"}:
        entry["static"] = static
    if dynamic not in {"-", "N/A", "None"}:
        entry["dynamic"] = dynamic
    if sync not in {"-", "N/A", "None"}:
        entry["sync"] = sync
    if flags not in {"-", "N/A", "None"}:
        entry["serg_flags"] = flags
    return canonical_interface_name(name, os=OS.CISCO_IOSXR), location, entry


def _is_address(value: str) -> bool:
    try:
        IPv6Address(value)
    except ValueError:
        return False
    return True


def _rows(output: str) -> Iterator[list[str]]:
    """Join an address printed alone with its remaining columns."""
    pending = ""
    for raw in output.splitlines():
        fields = raw.split()
        if not fields:
            continue
        if pending:
            if (
                len(fields) == 9
                and (
                    MAC_ADDRESS_RE.fullmatch(fields[1])
                    or fields[1] in {"-", "N/A", "None"}
                )
                and not _is_address(fields[0])
            ):
                fields.insert(0, pending)
                pending = ""
            elif _is_address(fields[0]) or fields[0] == "[Mcast":
                raise ValueError(f"Missing neighbor data: {pending}")
        if len(fields) == 1 and _is_address(fields[0]):
            pending = fields[0]
        else:
            yield fields
    if pending:
        raise ValueError(f"Missing neighbor data: {pending}")


@register(OS.CISCO_IOSXR, "show ipv6 neighbors detail")
class ShowIpv6NeighborsDetailParser(
    BaseParser[ShowIpv6NeighborsDetailResult, "ShowIpv6NeighborsDetailResultWithNulls"]
):
    """Parse show ipv6 neighbors detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6NeighborsDetailResult:
        """Extract ipv6 neighbors detail data."""
        neighbors: dict[str, dict[str, dict[str, Neighbor]]] = {}
        multicast: dict[str, dict[str, Neighbor]] = {}
        header = False
        for fields in _rows(output):
            if fields[:2] == ["IPv6", "Address"]:
                header = True
                continue
            if fields[:2] == ["[Mcast", "adjacency]"]:
                interfaces = multicast
                fields = fields[2:]
            elif _is_address(fields[0]):
                address = fields.pop(0)
                interfaces = neighbors.setdefault(address, {})
            else:
                continue
            name, location, entry = _entry(fields)
            locations = interfaces.setdefault(name, {})
            if location in locations:
                raise ValueError(f"Duplicate adjacency on {name} at {location}")
            locations[location] = entry
        if not (header or neighbors or multicast):
            raise ValueError("Missing IPv6 neighbor table")
        result: ShowIpv6NeighborsDetailResult = {}
        if header or neighbors:
            result["neighbors"] = neighbors
        if multicast:
            result["multicast_adjacencies"] = multicast
        return result
