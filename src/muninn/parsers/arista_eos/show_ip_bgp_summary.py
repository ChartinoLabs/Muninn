"""Parser for 'show ip bgp summary' command on Arista EOS.

Arista EOS emits two related layouts for ``show ip bgp summary``:

* **Legacy** — a single ``BGP router identifier X, local AS number Y`` line
  followed by a neighbor table whose final column is the combined
  ``State/PfxRcd`` (numeric when the session is established, a state name
  like ``Idle`` / ``Active`` otherwise).
* **Modern** — one or more ``BGP summary information for VRF <name>``
  banners, each followed by ``Router identifier X, local AS number Y`` and
  a neighbor table whose state and prefix-received / prefix-accepted
  columns are separate.

Both layouts are parsed into the same VRF-keyed structure.
"""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.arista_eos import show_ipv6_bgp_summary as bgp
from muninn.parsers.arista_eos.show_ip_bgp import _parse_local_as
from muninn.registry import register
from muninn.schema import NeighborAddress, VrfNameOrDefault
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_ip_bgp_summary import (
        ShowIpBgpSummaryResultWithNulls,
    )


class NeighborEntry(TypedDict):
    """Schema for a single BGP neighbor in the summary table."""

    description: NotRequired[str]
    bgp_version: int
    remote_as: int
    remote_as_asdot: NotRequired[str]
    msg_rcvd: int
    msg_sent: int
    in_queue: int
    out_queue: int
    up_down: str
    state: str
    prefixes_received: NotRequired[int]
    prefixes_accepted: NotRequired[int]


class VrfEntry(TypedDict):
    """Schema for a single VRF's BGP summary block."""

    router_id: str
    local_as: int
    local_as_asdot: NotRequired[str]
    neighbors: NotRequired[dict[NeighborAddress, NeighborEntry]]


class ShowIpBgpSummaryResult(TypedDict):
    """Schema for 'show ip bgp summary' parsed output on Arista EOS.

    The top-level value is keyed by VRF name.  Captures from the legacy
    single-VRF output (which does not name the VRF) are recorded under
    ``"default"``.
    """

    vrfs: dict[VrfNameOrDefault, VrfEntry]


def _build_neighbor(row: bgp.NeighborEntry) -> NeighborEntry:
    """Keep the IPv4 field names, integer AS, and established state spelling."""
    remote_as, asdot = _parse_local_as(row["remote_as"])
    state = row.get("state", "Established")
    entry = NeighborEntry(
        bgp_version=row["version"],
        remote_as=remote_as,
        msg_rcvd=row["msg_rcvd"],
        msg_sent=row["msg_sent"],
        in_queue=row["in_queue"],
        out_queue=row["out_queue"],
        up_down=row["up_down"],
        state="Established" if state.lower().startswith("estab") else state,
    )
    if asdot is not None:
        entry["remote_as_asdot"] = asdot
    if "description" in row:
        entry["description"] = row["description"]
    if "prefix_received" in row:
        entry["prefixes_received"] = row["prefix_received"]
    if "prefix_accepted" in row:
        entry["prefixes_accepted"] = row["prefix_accepted"]
    return entry


def _parse_vrf_section(lines: list[str]) -> VrfEntry:
    """Adapt the shared summary table to the IPv4 schema."""
    section = bgp._parse_vrf_section(lines)
    local_as, asdot = _parse_local_as(section["local_as"])
    entry = VrfEntry(router_id=section["router_id"], local_as=local_as)
    if asdot is not None:
        entry["local_as_asdot"] = asdot
    if "neighbors" in section:
        entry["neighbors"] = {
            address: _build_neighbor(row)
            for address, row in section["neighbors"].items()
        }
    return entry


@register(
    OS.ARISTA_EOS,
    r"show ip bgp summary vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip bgp summary vrf <vrf>",
)
@register(OS.ARISTA_EOS, "show ip bgp summary")
class ShowIpBgpSummaryParser(
    BaseParser["ShowIpBgpSummaryResult", "ShowIpBgpSummaryResultWithNulls"]
):
    """Parser for 'show ip bgp summary' on Arista EOS.

    Parses one or more VRF blocks into a ``vrfs`` mapping; each VRF entry
    contains its router-id, local AS, and a neighbor dict keyed by IP.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpSummaryResult:
        """Parse 'show ip bgp summary' output on Arista EOS.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed BGP summary information nested by VRF.

        Raises:
            ValueError: If no BGP router identifier / local-AS line is found.
        """
        sections = bgp._split_vrf_sections(output, cls.command)
        return {
            "vrfs": {name: _parse_vrf_section(rows) for name, rows in sections.items()}
        }
