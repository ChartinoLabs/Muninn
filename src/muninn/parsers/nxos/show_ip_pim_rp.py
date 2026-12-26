"""Parse 'show ip pim rp' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import COUNT, fields, insert, present, vrf_blocks
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_pim_rp import ShowIpPimRpResultWithNulls

RpAddress = Annotated[str, SchemaDoc("Rendezvous point address.")]


class RendezvousPoint(TypedDict):
    """RP information and advertised group prefixes."""

    rp_value: NotRequired[
        Annotated[
            int, SchemaDoc("Unlabeled number in parentheses after the RP address.")
        ]
    ]
    uptime: NotRequired[str]
    priority: NotRequired[int]
    rp_source: NotRequired[str]
    null_register_packing: NotRequired[str]
    group_ranges: NotRequired[list[str]]


class PimVrf(TypedDict, total=False):
    """Discovery configuration and reported rendezvous points."""

    bsr: str
    auto_rp: str
    bsr_rp_candidate_policy: str
    bsr_rp_policy: str
    auto_rp_announce_policy: str
    auto_rp_discovery_policy: str
    rps: dict[RpAddress, RendezvousPoint]


class ShowIpPimRpResult(TypedDict):
    """PIM RP status by VRF."""

    vrfs: dict[VrfName, PimVrf]


_GLOBAL = (
    re.compile(r"BSR (?P<bsr>\S+)"),
    re.compile(r"Auto-RP (?P<auto_rp>\S+)"),
    re.compile(r"BSR RP Candidate policy: (?P<bsr_rp_candidate_policy>.+)"),
    re.compile(r"BSR RP policy: (?P<bsr_rp_policy>.+)"),
    re.compile(r"Auto-RP Announce policy: (?P<auto_rp_announce_policy>.+)"),
    re.compile(r"Auto-RP Discovery policy: (?P<auto_rp_discovery_policy>.+)"),
)
_DETAILS = (
    re.compile(r"uptime: (?P<uptime>\S+) priority: (?P<priority>\S+),"),
    re.compile(
        r"RP-source: (?P<rp_source>.+), "
        r"Null-Register Packing (?P<null_register_packing>\S+)"
    ),
)


def _vrf(rows: list[str]) -> PimVrf:
    settings: dict[str, object] = {}
    rps: dict[str, dict[str, object]] = {}
    rp: dict[str, object] | None = None
    ranges: list[str] | None = None
    for line in rows:
        if match := re.fullmatch(rf"RP: ({IPV4_ADDRESS}), \(({COUNT})\),", line):
            rp = {}
            if present(match[2]):
                rp["rp_value"] = int(match[2])
            insert(rps, match[1], rp, line)
            ranges = None
        elif rp is None:
            if not fields(settings, line, _GLOBAL):
                raise ValueError(f"Invalid RP configuration: {line}")
        elif line == "group ranges:":
            ranges = []
            insert(rp, "group_ranges", ranges, line)
        elif ranges is not None and re.fullmatch(IPV4_PREFIX, line):
            ranges.append(line)
        elif not fields(rp, line, _DETAILS, {"priority"}):
            raise ValueError(f"Invalid RP detail: {line}")
    if rps:
        settings["rps"] = rps
    return cast(PimVrf, settings)


@register(OS.CISCO_NXOS, "show ip pim rp")
@register(
    OS.CISCO_NXOS,
    r"show ip pim rp vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip pim rp vrf <vrf>",
)
class ShowIpPimRpParser(BaseParser[ShowIpPimRpResult, "ShowIpPimRpResultWithNulls"]):
    """Parse 'show ip pim rp' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpPimRpResult:
        """Parse 'show ip pim rp' output."""
        vrfs: dict[str, PimVrf] = {}
        for name, rows in vrf_blocks(output, "PIM RP Status Information"):
            insert(vrfs, name, _vrf(rows), name)
        if not vrfs:
            raise ValueError("No PIM RP status sections")
        return {"vrfs": vrfs}
