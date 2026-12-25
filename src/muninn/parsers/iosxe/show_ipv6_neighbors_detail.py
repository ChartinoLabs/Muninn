"""Parse IOS-XE detailed IPv6 neighbors."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import NUMBER, PLACEHOLDER, has_value
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_neighbors_detail import (
        ShowIpv6NeighborsDetailResultWithNulls,
    )


class NeighborDetail(TypedDict):
    """Neighbor discovery cache entry on one interface."""

    trlv: NotRequired[int]
    age: NotRequired[int]
    link_layer_address: NotRequired[str]
    state: NotRequired[str]


class ShowIpv6NeighborsDetailResult(TypedDict):
    """IPv6 neighbors by address and local interface."""

    neighbors: dict[NeighborAddress, dict[LocalInterface, NeighborDetail]]


_ADDRESS = r"[\da-fA-F]*:[\da-fA-F:]+"
_ROW = (
    rf"({_ADDRESS})\s+{NUMBER}\s+{NUMBER}\s+"
    rf"({MAC_ADDRESS}|{PLACEHOLDER})\s+(\S+)\s+({INTERFACE_NAME})"
)


def _neighbor(lines: Lines, columns: list[int]) -> re.Match[str]:
    line = lines.rows.popleft()
    if re.fullmatch(_ADDRESS, line) and lines.rows:
        line = line.ljust(columns[0]) + lines.rows.popleft()
    if match := re.fullmatch(_ROW, line):
        return match
    # Right-aligned counters can be blank. Preserve the offset when
    # the address column is wider than the heading.
    mac = re.search(rf"\b{MAC_ADDRESS}\b", line)
    port = re.search(rf"\s({INTERFACE_NAME})$", line)
    if not port:
        raise ValueError(f"Missing IPv6 neighbor interface: {line}")
    state = re.search(r"\S+$", line[: port.start()].rstrip())
    if mac:
        offset = mac.start() - columns[2]
    elif state and state.start() >= columns[3]:
        offset = state.start() - columns[3]
    else:
        offset = port.start(1) - columns[-1]
    starts = [0, *(pos + offset for pos in columns[:-1]), port.start(1)]
    cells = [
        line[start:end].strip() or "-"
        for start, end in zip(starts, [*starts[1:], None], strict=True)
    ]
    if match := re.fullmatch(_ROW, " ".join(cells)):
        return match
    raise ValueError(f"Invalid IPv6 neighbor: {line}")


@register(OS.CISCO_IOSXE, "show ipv6 neighbors detail")
class ShowIpv6NeighborsDetailParser(
    BaseParser[ShowIpv6NeighborsDetailResult, "ShowIpv6NeighborsDetailResultWithNulls"]
):
    """Parse IOS-XE detailed IPv6 neighbors."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6NeighborsDetailResult:
        """Keep each interface for a link-local address."""
        lines = Lines(command_body(output, cls.command))
        header = lines.expect(
            r"IPv6 Address\s+TRLV\s+Age\s+Link-layer Addr\s+State\s+Interface"
        )[0]
        columns = [
            header.index(key)
            for key in ("TRLV", "Age", "Link-layer", "State", "Interface")
        ]
        neighbors: dict[str, dict[str, NeighborDetail]] = {}
        while lines.rows:
            row = _neighbor(lines, columns)
            interface = canonical_interface_name(row[6], os=OS.CISCO_IOSXE)
            ports = neighbors.setdefault(row[1], {})
            if interface in ports:
                raise ValueError(f"Duplicate neighbor: {row[0]}")
            entry: NeighborDetail = {}
            if row[2]:
                entry["trlv"] = int(row[2])
            if row[3]:
                entry["age"] = int(row[3])
            if has_value(row[4]):
                entry["link_layer_address"] = row[4]
            if has_value(row[5]):
                entry["state"] = row[5]
            ports[interface] = entry
        if not neighbors:
            raise ValueError("No IPv6 neighbor details")
        return {"neighbors": neighbors}
