"""Parse IOS-XE detailed IPv6 PIM neighbor tables."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ipv6_multicast import (
    ADDRESS,
    absent,
    fields,
    table_rows,
)
from muninn.parsers.iosxe._multicast import CELL, counter
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ipv6_pim_neighbor_detail import (
        ShowIpv6PimNeighborDetailResultWithNulls,
    )


class Neighbor(TypedDict, total=False):
    """PIM neighbor timers, election details, and address list."""

    uptime: str
    expires: str
    capabilities: list[str]
    is_dr: bool
    dr_priority: int
    additional_addresses: list[str]


class ShowIpv6PimNeighborDetailResult(TypedDict):
    """Hello option types and neighbors by local interface and address."""

    address_list_hello_option_types: NotRequired[list[int]]
    neighbors: dict[LocalInterface, dict[NeighborAddress, Neighbor]]


_HELLO = re.compile(
    rf"Address-list Hello option included as type ({CELL}) and ({CELL})"
)
_ROW = re.compile(
    rf"({ADDRESS}) ({INTERFACE_NAME}) (?P<uptime>\S+) (?P<expires>\S+) "
    r"(.+?) (?P<dr_priority>\S+)"
)


def _aligned(output: str) -> Iterator[str]:
    """Separate a full interface column and keep multiword modes together."""
    output = re.sub(
        rf"(?m)^([ \t]*{ADDRESS})[ \t]*\r?\n[ \t]+(?={INTERFACE_NAME}\s)",
        r"\1 ",
        output,
    )
    uptime = priority = 0
    for line in output.expandtabs().splitlines():
        if line.lstrip().startswith("Neighbor Address(es)") and "Uptime" in line:
            uptime = line.index("Uptime")
            priority = line.find("pri")
        elif uptime and len(line) > uptime:
            key = line[:uptime].split()
            if len(key) == 2 and INTERFACE_NAME_RE.fullmatch(key[1]):
                if len(line.rstrip()) <= priority and not line.split()[-1].isdecimal():
                    line = line.rstrip() + " -"
                if not INTERFACE_NAME_RE.fullmatch(line.split()[1]):
                    line = line[:uptime] + " " + line[uptime:]
        yield line


def _hello(match: re.Match[str]) -> list[int]:
    types = []
    for value in match.groups():
        if (number := counter(value, match.string)) is not None:
            types.append(number)
    return types


def _neighbor(result: ShowIpv6PimNeighborDetailResult, line: str) -> Neighbor:
    match = _ROW.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid PIM neighbor: {line}")
    name = canonical_interface_name(match[2], os=OS.CISCO_IOSXE)
    peers = result["neighbors"].setdefault(name, {})
    if match[1] in peers:
        raise ValueError(f"Duplicate PIM neighbor: {line}")
    peer = peers[match[1]] = cast(Neighbor, fields(match, "dr_priority"))
    modes = [flag for flag in match[5].split() if not absent(flag)]
    if modes and modes[-1] == "DR":
        peer["is_dr"] = True
        modes.pop()
    if modes:
        peer["capabilities"] = modes
    return peer


@register(
    OS.CISCO_IOSXE,
    r"show ipv6 pim vrf (?P<vrf>[^\s|]+) neighbor detail",
    doc_template="show ipv6 pim vrf <vrf> neighbor detail",
)
@register(OS.CISCO_IOSXE, "show ipv6 pim neighbor detail")
class ShowIpv6PimNeighborDetailParser(
    BaseParser[
        ShowIpv6PimNeighborDetailResult, "ShowIpv6PimNeighborDetailResultWithNulls"
    ]
):
    """Parse show ipv6 pim neighbor detail."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpv6PimNeighborDetailResult:
        """Associate address-only rows with the preceding interface and peer."""
        result = ShowIpv6PimNeighborDetailResult(neighbors={})
        peer = None
        for line in table_rows(
            "\n".join(_aligned(output)),
            "PIM Neighbor Table",
            "Mode: B - Bidir Capable, G - GenID Capable",
            "Neighbor Address(es) Interface Uptime Expires Mode DR pri",
            key=rf"{ADDRESS}\s+{INTERFACE_NAME}",
            columns=("Uptime", "Expires", "Mode", "DR pri"),
        ):
            if match := _HELLO.fullmatch(line):
                if peer is not None or "address_list_hello_option_types" in result:
                    raise ValueError(f"Unexpected PIM Hello option: {line}")
                if types := _hello(match):
                    result["address_list_hello_option_types"] = types
            elif peer is not None and re.fullmatch(ADDRESS, line):
                addresses = peer.setdefault("additional_addresses", [])
                if line in addresses:
                    raise ValueError(f"Duplicate PIM address: {line}")
                addresses.append(line)
            else:
                peer = _neighbor(result, line)
        if not result["neighbors"]:
            raise ValueError("No PIM neighbors found")
        return result
