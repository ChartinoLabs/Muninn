"""Parse IOS-XE 'show bfd neighbors' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_bfd_neighbors import BfdResultWithNulls


class BfdNeighbor(TypedDict):
    """Session summary for one interface."""

    ld_rd: NotRequired[
        Annotated[
            str, SchemaDoc("Local and remote BFD discriminators separated by a slash.")
        ]
    ]
    rh_rs: NotRequired[
        Annotated[str, SchemaDoc("Remote BFD status from the RH/RS column.")]
    ]
    state: NotRequired[str]


class BfdResult(TypedDict):
    """BFD sessions by neighbor and interface."""

    address_family: str
    neighbors: dict[NeighborAddress, dict[LocalInterface, BfdNeighbor]]


def _session(line: str) -> tuple[str, str, BfdNeighbor]:
    columns = re.split(r"\s{2,}", line)
    if len(columns) != 5:
        columns = line.split()
    address, ld_rd, rh_rs, state, interface = columns
    entry: BfdNeighbor = {}
    placeholders = {"n/a", "-", "none"}
    if ld_rd.lower() not in placeholders:
        if not re.fullmatch(r"\d+/\d+", ld_rd):
            raise ValueError(f"Malformed BFD discriminators: {line}")
        entry["ld_rd"] = ld_rd
    if rh_rs.lower() not in placeholders:
        entry["rh_rs"] = rh_rs
    if state.lower() not in placeholders:
        entry["state"] = state
    if len(interface.split()) != 1 or interface.lower() in placeholders:
        raise ValueError(f"Missing or invalid BFD interface: {line}")
    return address, canonical_interface_name(interface, os=OS.CISCO_IOSXE), entry


@register(OS.CISCO_IOSXE, "show bfd neighbors")
class ShowBfdNeighborsParser(BaseParser[BfdResult, "BfdResultWithNulls"]):
    """Parse BFD session summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BFD, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> BfdResult:
        """Read IPv4 sessions."""
        neighbors: dict[str, dict[str, BfdNeighbor]] = {}
        family = ""
        for raw in output.splitlines():
            line = raw.strip()
            if line == "IPv4 Sessions":
                family = line.split()[0]
            elif re.match(rf"{IPV4_ADDRESS}(?:\s|$)", line):
                address, name, entry = _session(line)
                neighbors.setdefault(address, {})[name] = entry
        if not family or not neighbors:
            raise ValueError("No IPv4 BFD sessions")
        return {"address_family": family, "neighbors": neighbors}
