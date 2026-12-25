"""Parse IOS-XE BGP neighbor policies by address family and VRF."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._bgp import bgp_lines
from muninn.parsers.iosxe.show_ip_bgp_template_peer_policy import (
    Policies,
    parse_policies,
)
from muninn.registry import register
from muninn.schema import AddressFamily, NeighborAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bgp_all_neighbors_policy import (
        ShowBgpAllNeighborsPolicyResultWithNulls,
    )


class PolicyEntry(TypedDict):
    """Settings printed under a neighbor heading."""

    locally_configured_policies: NotRequired[Policies]


class FamilyEntry(PolicyEntry):
    """Policies for a family, optionally scoped to a VRF."""

    vrfs: NotRequired[dict[VrfName, PolicyEntry]]


class NeighborEntry(TypedDict):
    """Address families printed for one neighbor."""

    address_families: dict[AddressFamily, FamilyEntry]


class ShowBgpAllNeighborsPolicyResult(TypedDict):
    """Policies grouped by BGP neighbor."""

    neighbors: dict[NeighborAddress, NeighborEntry]


_HEADER = re.compile(r"Neighbor: (\S+), Address-Family: ([^(]+?)(?: \(([^)]+)\))?")


@register(
    OS.CISCO_IOSXE,
    r"show bgp all neighbors (?P<neighbor>[\dA-Fa-f:.]+) policy",
    doc_template="show bgp all neighbors <neighbor> policy",
)
class ShowBgpAllNeighborsPolicyParser(
    BaseParser[
        ShowBgpAllNeighborsPolicyResult, "ShowBgpAllNeighborsPolicyResultWithNulls"
    ]
):
    """Parse local policies for a BGP neighbor."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowBgpAllNeighborsPolicyResult:
        """Keep families with no printed policy commands."""
        neighbors: dict[str, NeighborEntry] = {}
        seen: set[tuple[str, str, str | None]] = set()
        output = re.sub(r"(?m)^(\s*Neighbor: .+?)\s*\n\s*(?=\()", r"\1 ", output)
        lines = [line.strip() for line in bgp_lines(output)]
        index = 0
        while index < len(lines):
            line = lines[index]
            index += 1
            if not neighbors and re.match(r"(?:\S+[>#]\s*)?show bgp ", line, re.I):
                continue
            match = _HEADER.fullmatch(line)
            if not match or (match[1], match[2], match[3]) in seen:
                raise ValueError(f"Invalid or duplicate neighbor policy: {line}")
            seen.add((match[1], match[2], match[3]))
            neighbor, family, vrf = match.groups()
            families = neighbors.setdefault(neighbor, {"address_families": {}})[
                "address_families"
            ]
            entry = families.setdefault(family, {})
            target: PolicyEntry = entry
            if vrf:
                target = entry.setdefault("vrfs", {}).setdefault(vrf, {})
            if index < len(lines) and lines[index] == "Locally configured policies:":
                start = index + 1
                index = start
                while index < len(lines) and not lines[index].startswith("Neighbor:"):
                    index += 1
                target["locally_configured_policies"] = parse_policies(
                    lines[start:index]
                )
        if not neighbors:
            raise ValueError("No BGP neighbor policies found")
        return {"neighbors": neighbors}
