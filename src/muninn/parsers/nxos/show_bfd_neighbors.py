"""Parser for 'show bfd neighbors' command on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bfd_neighbors import ShowBfdNeighborsResultWithNulls


class BfdNeighborEntry(TypedDict):
    """Schema for a single BFD neighbor session."""

    our_address: str
    marker: NotRequired[str]
    local_discriminator: int
    remote_discriminator: int
    rh_rs: str
    holddown: NotRequired[int]
    holddown_multiplier: int
    state: str
    vrf: str
    session_type: str


class ShowBfdNeighborsResult(TypedDict):
    """Schema for 'show bfd neighbors' parsed output on NX-OS.

    Keyed by neighbor address, then by canonical interface name.
    Multiple sessions to the same neighbor on different interfaces
    are represented as separate entries.
    """

    neighbors: dict[NeighborAddress, dict[LocalInterface, BfdNeighborEntry]]
    total_entries: NotRequired[int]


# Tabular data line — starts with optional * then an IP address
_DATA_LINE_RE = re.compile(
    r"^(?P<marker>\*)?"
    rf"(?P<our_addr>{IPV4_ADDRESS})\s+"
    rf"(?P<neigh_addr>{IPV4_ADDRESS})\s+"
    r"(?P<ld>\d+)/(?P<rd>\d+)\s+"
    r"(?P<rh_rs>\S+)\s+"
    r"(?P<holddown>\d+|N/A|--?)\((?P<multiplier>\d+)\)\s+"
    r"(?P<state>\S+)\s+"
    r"(?P<intf>\S+)\s+"
    r"(?P<vrf>\S+)\s+"
    r"(?P<type>\S+)(?:\s+\S+)?\s*$"
)


@register(OS.CISCO_NXOS, "show bfd neighbor")
@register(OS.CISCO_NXOS, "show bfd neighbors")
class ShowBfdNeighborsParser(
    BaseParser["ShowBfdNeighborsResult", "ShowBfdNeighborsResultWithNulls"]
):
    """Parser for 'show bfd neighbors' command on NX-OS.

    Parses BFD neighbor session information from tabular output.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BFD, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBfdNeighborsResult:
        """Parse 'show bfd neighbors' output on NX-OS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed BFD neighbors keyed by neighbor address, then interface.

        Raises:
            ValueError: If no BFD neighbors found in output.
        """
        neighbors: dict[str, dict[str, BfdNeighborEntry]] = {}

        for line in output.splitlines():
            m = _DATA_LINE_RE.match(line)
            if not m:
                continue

            neigh_addr = m.group("neigh_addr")
            interface = canonical_interface_name(m.group("intf"), os=OS.CISCO_NXOS)

            entry: BfdNeighborEntry = {
                "our_address": m.group("our_addr"),
                "local_discriminator": int(m.group("ld")),
                "remote_discriminator": int(m.group("rd")),
                "rh_rs": m.group("rh_rs"),
                "holddown_multiplier": int(m.group("multiplier")),
                "state": m.group("state"),
                "vrf": m.group("vrf"),
                "session_type": m.group("type"),
            }

            if m["marker"]:
                entry["marker"] = m["marker"]
            if m["holddown"].isdecimal():
                entry["holddown"] = int(m["holddown"])
            if interface in neighbors.get(neigh_addr, {}):
                raise ValueError(
                    f"Duplicate BFD session for {neigh_addr} on {interface}"
                )
            if neigh_addr not in neighbors:
                neighbors[neigh_addr] = {}
            neighbors[neigh_addr][interface] = entry

        if not neighbors:
            msg = "No BFD neighbors found in output"
            raise ValueError(msg)

        return {"neighbors": neighbors}
