"""Parser for 'show ip ospf' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, Required, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS, IPV4_PREFIX
from muninn.registry import register
from muninn.schema import AreaId, OspfProcessId, Prefix, VrfName
from muninn.tags import ParserTag

from ._routing import MISSING, blocks, fields, insert, lines_of, present, row_fields

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_ospf import ShowIpOspfResultWithNulls


class AreaRange(TypedDict, total=False):
    """Summary range and configured advertisement policy."""

    state: str
    num_nets: int
    advertise: str
    configured_cost: int


class Area(TypedDict, total=False):
    """Area configuration, interfaces, and SPF statistics."""

    name: str
    status: str
    area_type: str
    stub_default_route_cost: int
    age: str
    interfaces: int
    active_interfaces: int
    passive_interfaces: int
    loopback_interfaces: int
    authentication: str
    spf_runs: int
    last_spf_seconds: float
    ranges: dict[Prefix, AreaRange]
    lsas: int
    checksum_sum: str


class AreaCounts(TypedDict, total=False):
    """Printed area counts by type."""

    total: int
    normal: int
    stub: int
    nssa: int


class OspfProcess(TypedDict, total=False):
    """Router identity, process settings, throttling timers, and area summaries."""

    router_id: Required[str]
    instance_number: int
    domain_id_type: str
    domain_id_value: str
    stateful_high_availability: str
    graceful_restart: str
    grace_period: int
    grace_state: str
    bfd: str
    last_graceful_restart_exit_status: str
    single_tos: str
    supports_opaque_lsa: bool
    router_role: str
    redistributing_external_routes_from: list[str]
    administrative_distance: int
    originating_router_lsa_with_maximum_metric: bool
    reference_bandwidth_mbps: int
    spf_throttling_delay_ms: float
    spf_throttling_hold_ms: float
    spf_throttling_maximum_wait_ms: float
    lsa_throttling_start_ms: float
    lsa_throttling_hold_interval_ms: float
    lsa_throttling_maximum_wait_ms: float
    minimum_lsa_arrival_ms: float
    lsa_group_pacing_seconds: int
    maximum_non_self_generated_lsas: int
    maximum_paths: int
    external_lsas: int
    external_lsas_checksum: str
    opaque_as_lsas: int
    opaque_as_lsas_checksum: str
    area_counts: AreaCounts
    active_area_counts: AreaCounts
    install_discard_route_external: bool
    install_discard_route_internal: bool
    areas: dict[AreaId, Area]


class VrfEntry(TypedDict):
    """OSPF processes in this VRF."""

    processes: dict[OspfProcessId, OspfProcess]


_PROCESS = re.compile(rf"Routing Process (\S+) with ID ({IPV4_ADDRESS}) VRF (\S+)")
_SETTINGS = (
    r"Routing Process Instance Number (?P<instance_number>\S+)",
    r"Domain ID type (?P<domain_id_type>\S+), Value (?P<domain_id_value>\S+)",
    r"Stateful High Availability (?P<stateful_high_availability>.+)",
    r"Graceful-restart is (?P<graceful_restart>.+)",
    r"Grace period: (?P<grace_period>\S+) state: (?P<grace_state>.+)",
    r"BFD is (?P<bfd>.+)",
    r"Last graceful restart exit status: (?P<last_graceful_restart_exit_status>.+)",
    r"Supports only single TOS\((?P<single_tos>\S+)\) routes",
    r"(?P<supports_opaque_lsa>Supports opaque LSA)",
    r"This router is an (?P<router_role>.+)\.",
    r"Administrative distance (?P<administrative_distance>\S+)",
    r"(?P<originating_router_lsa_with_maximum_metric>Originating router LSA "
    r"with maximum metric)",
    r"Reference Bandwidth is (?P<reference_bandwidth_mbps>\S+) Mbps",
    r"SPF throttling delay time of (?P<spf_throttling_delay_ms>\S+) msecs,",
    r"SPF throttling hold time of (?P<spf_throttling_hold_ms>\S+) msecs,",
    r"SPF throttling maximum wait time of "
    r"(?P<spf_throttling_maximum_wait_ms>\S+) msecs",
    r"LSA throttling start time of (?P<lsa_throttling_start_ms>\S+) msecs,",
    r"LSA throttling hold interval of (?P<lsa_throttling_hold_interval_ms>\S+) msecs,",
    r"LSA throttling maximum wait time of "
    r"(?P<lsa_throttling_maximum_wait_ms>\S+) msecs",
    r"Minimum LSA arrival (?P<minimum_lsa_arrival_ms>\S+) msec",
    r"LSA group pacing timer (?P<lsa_group_pacing_seconds>\S+) secs",
    r"Maximum number of non self-generated LSA allowed "
    r"(?P<maximum_non_self_generated_lsas>\S+)",
    r"Maximum paths to destination (?P<maximum_paths>\S+)",
    r"Number of external LSAs (?P<external_lsas>\S+), checksum sum "
    r"(?P<external_lsas_checksum>\S+)",
    r"Number of opaque AS LSAs (?P<opaque_as_lsas>\S+), checksum sum "
    r"(?P<opaque_as_lsas_checksum>\S+)",
    r"(?P<install_discard_route_external>Install discard route for summarized "
    r"external routes\.)",
    r"(?P<install_discard_route_internal>Install discard route for summarized "
    r"internal routes\.)",
)
_COUNTS = re.compile(
    r"Number of (active )?areas is (?P<total>\S+), (?P<normal>\S+) normal, "
    r"(?P<stub>\S+) stub, (?P<nssa>\S+) nssa"
)
_AREA = re.compile(r"Area ([^ (]+)?\((\S+)\)(?: \((.+)\))?")
_AREA_FIELDS = (
    r"This area is a (?P<area_type>.+) area",
    r"Generates stub default route with cost (?P<stub_default_route_cost>\S+)",
    r"Area has existed for (?P<age>\S+)",
    r"Interfaces in this area: (?P<interfaces>\S+)\s+"
    r"Active interfaces: (?P<active_interfaces>\S+)",
    r"Passive interfaces: (?P<passive_interfaces>\S+)\s+"
    r"Loopback interfaces: (?P<loopback_interfaces>\S+)",
    r"(?P<authentication>.+?) authentication(?: available)?",
    r"SPF calculation has run (?P<spf_runs>\S+) times",
    rf"Last SPF ran for (?:(?P<last_spf_seconds>\S+)s|{MISSING})",
    r"Number of LSAs: (?P<lsas>\S+), checksum sum (?P<checksum_sum>\S+)",
)
_RANGE = re.compile(
    rf"({IPV4_PREFIX}) (?P<state>\S+) \(Num nets: (?P<num_nets>\S+)\) "
    r"(?P<advertise>\S+) Cost configured (?P<configured_cost>\S+)"
)


def _area(header: re.Match[str], lines: list[str]) -> Area:
    rows = []
    area: Area = {}
    if present(header[1]):
        area["name"] = header[1]
    if present(header[3]):
        area["status"] = header[3]
    for line in lines:
        if line == "Area ranges are" and "ranges" not in area:
            area["ranges"] = {}
        elif "ranges" in area and (m := _RANGE.fullmatch(line)):
            entry = cast(AreaRange, row_fields(m, num_nets=int, configured_cost=int))
            insert(area["ranges"], m[1], entry, line)
        else:
            rows.append(line)
    data = fields(
        rows,
        _AREA_FIELDS,
        stub_default_route_cost=int,
        interfaces=int,
        active_interfaces=int,
        passive_interfaces=int,
        loopback_interfaces=int,
        spf_runs=int,
        last_spf_seconds=float,
        lsas=int,
    )
    if data.get("authentication") == "No":
        data["authentication"] = "none"
    return {**area, **data}


def _settings(lines: list[str]) -> dict[str, object]:
    rows = []
    sections: dict[str, object] = {}
    sources = None
    for line in lines:
        if match := _COUNTS.fullmatch(line):
            sources = None
            key = "active_area_counts" if match[1] else "area_counts"
            counts = row_fields(match, total=int, normal=int, stub=int, nssa=int)
            insert(sections, key, counts, line)
        elif line == "Redistributing External Routes from":
            sources = []
            insert(sections, "redistributing_external_routes_from", sources, line)
        elif sources is not None and re.fullmatch(r"\S+", line):
            if present(line):
                sources.append(line)
        else:
            sources = None
            rows.append(line)
    sections.update(
        fields(
            rows,
            _SETTINGS,
            instance_number=int,
            grace_period=int,
            supports_opaque_lsa=bool,
            administrative_distance=int,
            originating_router_lsa_with_maximum_metric=bool,
            reference_bandwidth_mbps=int,
            spf_throttling_delay_ms=float,
            spf_throttling_hold_ms=float,
            spf_throttling_maximum_wait_ms=float,
            lsa_throttling_start_ms=float,
            lsa_throttling_hold_interval_ms=float,
            lsa_throttling_maximum_wait_ms=float,
            minimum_lsa_arrival_ms=float,
            lsa_group_pacing_seconds=int,
            maximum_non_self_generated_lsas=int,
            maximum_paths=int,
            external_lsas=int,
            opaque_as_lsas=int,
            install_discard_route_external=bool,
            install_discard_route_internal=bool,
        )
    )
    return sections


def _process(router_id: str, lines: list[str]) -> OspfProcess:
    start = next(
        (i for i, line in enumerate(lines) if _AREA.fullmatch(line)), len(lines)
    )
    process = cast(OspfProcess, _settings(lines[:start]))
    process["router_id"] = router_id
    if start < len(lines):
        for header, body in blocks(lines[start:], _AREA):
            insert(
                process.setdefault("areas", {}),
                header[2],
                _area(header, body),
                header[0],
            )
    return process


class ShowIpOspfResult(TypedDict):
    """Schema for 'show ip ospf' output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_NXOS,
    r"show ip ospf(?: vrf (?P<vrf>[^|\s]+))?",
    doc_template="show ip ospf [vrf <vrf>]",
)
class ShowIpOspfParser(BaseParser[ShowIpOspfResult, "ShowIpOspfResultWithNulls"]):
    """Parse 'show ip ospf' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpOspfResult:
        """Group the CLI output by VRF and process."""
        vrfs: dict[str, VrfEntry] = {}
        for header, body in blocks(lines_of(output), _PROCESS):
            process, router_id, vrf = header.groups()
            processes = vrfs.setdefault(vrf, {"processes": {}})["processes"]
            insert(processes, process, _process(router_id, body), header[0])
        return {"vrfs": vrfs}
