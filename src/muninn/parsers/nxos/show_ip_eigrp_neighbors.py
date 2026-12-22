"""Parser for 'show ip eigrp neighbors' command on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import NeighborAddress, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_eigrp_neighbors import (
        ShowIpEigrpNeighborsResultWithNulls,
    )

AsNumber = Annotated[str, SchemaDoc("EIGRP autonomous system number.")]


class EigrpNeighborEntry(TypedDict):
    """Schema for a single EIGRP neighbor entry."""

    peer_handle: int
    interface: str
    hold_time: int
    uptime: str
    srtt: int
    rto: int
    queue_count: int
    sequence_number: int


class EigrpVrfEntry(TypedDict):
    """Neighbors in one VRF of an EIGRP process."""

    neighbors: dict[NeighborAddress, EigrpNeighborEntry]


class EigrpProcessEntry(TypedDict):
    """VRFs reported for a single EIGRP process."""

    vrfs: dict[VrfName, EigrpVrfEntry]


class ShowIpEigrpNeighborsResult(TypedDict):
    """Schema for 'show ip eigrp neighbors' parsed output on NX-OS."""

    processes: dict[AsNumber, EigrpProcessEntry]


# --- Compiled regex patterns ---

_PROCESS_HEADER_RE = re.compile(
    r"^IP-EIGRP\s+neighbors\s+for\s+process\s+(?P<as_num>\d+)"
    r"\s+VRF\s+(?P<vrf>\S+)$"
)

_NEIGHBOR_RE = re.compile(
    r"^(?P<peer_handle>\d+)\s+"
    r"(?P<address>\S+)\s+"
    r"(?P<interface>[A-Za-z]+[\d/\.]+)\s+"
    r"(?P<hold>\d+)\s+"
    r"(?P<uptime>\S+)\s+"
    r"(?P<srtt>\d+)\s+"
    r"(?P<rto>\d+)\s+"
    r"(?P<q_cnt>\d+)\s+"
    r"(?P<seq_num>\d+)$"
)


@register(OS.CISCO_NXOS, "show ip eigrp neighbors")
class ShowIpEigrpNeighborsParser(
    BaseParser["ShowIpEigrpNeighborsResult", "ShowIpEigrpNeighborsResultWithNulls"]
):
    """Parser for 'show ip eigrp neighbors' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.EIGRP,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpEigrpNeighborsResult:
        """Parse 'show ip eigrp neighbors' output."""
        processes: dict[str, EigrpProcessEntry] = {}
        current_vrf: EigrpVrfEntry | None = None

        for line in output.splitlines():
            line = line.strip()

            m = _PROCESS_HEADER_RE.match(line)
            if m:
                process = processes.setdefault(m.group("as_num"), {"vrfs": {}})
                current_vrf = process["vrfs"].setdefault(
                    m.group("vrf"), {"neighbors": {}}
                )
                continue

            m = _NEIGHBOR_RE.match(line)
            if m:
                if current_vrf is None:
                    msg = "Neighbor line found before process header"
                    raise ValueError(msg)

                address = m.group("address")
                entry: EigrpNeighborEntry = {
                    "peer_handle": int(m.group("peer_handle")),
                    "interface": canonical_interface_name(
                        m.group("interface"),
                        os=OS.CISCO_NXOS,
                    ),
                    "hold_time": int(m.group("hold")),
                    "uptime": m.group("uptime"),
                    "srtt": int(m.group("srtt")),
                    "rto": int(m.group("rto")),
                    "queue_count": int(m.group("q_cnt")),
                    "sequence_number": int(m.group("seq_num")),
                }
                current_vrf["neighbors"][address] = entry
                continue

        return {"processes": processes}
