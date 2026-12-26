"""Parse IOS-XR show eigrp [<process>] ipv4 [vrf <vrf>] neighbors [<detail>]."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import (
    IPV4_ADDRESS_RE,
)
from muninn.registry import register
from muninn.schema import LocalInterface, NeighborAddress, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_eigrp_ipv4_neighbors import ResultWithNulls

ProcessName = Annotated[
    str,
    SchemaDoc("EIGRP process name from the VR field or `null` for an unnamed process."),
]
AutonomousSystem = Annotated[str, SchemaDoc("EIGRP autonomous system number.")]


class Neighbor(TypedDict):
    """Neighbor timers and optional detail."""

    handle: int
    hold_seconds: int
    uptime: str
    srtt_ms: int
    rto: int
    queue_count: int
    sequence: int
    bfd: NotRequired[str]
    version: NotRequired[str]
    retransmissions: NotRequired[int]
    retries: NotRequired[int]
    prefixes: NotRequired[int]


class Result(TypedDict):
    """VRF, virtual router, AS, neighbor address and interface."""

    vrfs: dict[
        VrfName,
        dict[
            ProcessName,
            dict[
                AutonomousSystem, dict[NeighborAddress, dict[LocalInterface, Neighbor]]
            ],
        ],
    ]


def _detail(line: str, neighbor: Neighbor) -> None:
    if line.startswith("BFD "):
        neighbor["bfd"] = line[4:]
    elif m := re.fullmatch(
        r"Version (\S+), Retrans: (\d+), Retries: (\d+)(?:, Prefixes: (\d+))?", line
    ):
        neighbor.update(version=m[1], retransmissions=int(m[2]), retries=int(m[3]))
        if m[4]:
            neighbor["prefixes"] = int(m[4])


@register(OS.CISCO_IOSXR, "show eigrp neighbors")
@register(
    OS.CISCO_IOSXR,
    (
        r"show eigrp(?: (?P<process>\S+))? ipv4(?: vrf (?P<vrf>\S+))? "
        r"neighbors(?: (?P<detail>detail))?"
    ),
    doc_template="show eigrp [<process>] ipv4 [vrf <vrf>] neighbors [<detail>]",
)
class ShowEigrpIpv4NeighborsParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show eigrp [<process>] ipv4 [vrf <vrf>] neighbors [<detail>]."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.EIGRP}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(vrfs={})
        neighbors = None
        neighbor = None
        for line in map(str.strip, output.splitlines()):
            if m := re.fullmatch(
                r"IPv4-EIGRP (?:VR\((.+)\) )?Neighbors for AS\(([^)]+)\) VRF (.+)", line
            ):
                neighbors = (
                    result["vrfs"]
                    .setdefault(m[3], {})
                    .setdefault(m[1] or "null", {})
                    .setdefault(m[2], {})
                )
                neighbor = None
            elif neighbors is not None and re.match(r"\d+\s", line):
                h, ip, iface, hold, uptime, srtt, rto, q, seq = line.split()
                links = neighbors.setdefault(ip, {})
                name = canonical_interface_name(iface, os=OS.CISCO_IOSXR)
                if not IPV4_ADDRESS_RE.fullmatch(ip) or name in links:
                    raise ValueError(line)
                neighbor = Neighbor(
                    handle=int(h),
                    hold_seconds=int(hold),
                    uptime=uptime,
                    srtt_ms=int(srtt),
                    rto=int(rto),
                    queue_count=int(q),
                    sequence=int(seq),
                )
                links[name] = neighbor
            elif neighbor is not None:
                _detail(line, neighbor)
        if not result["vrfs"]:
            raise ValueError("Missing EIGRP neighbors header")
        return result
