"""Parse Junos show ospf overview output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AreaId
from muninn.tags import ParserTag

from ._ospf import NUMBER, InstanceName, TopologyName, insert, lines, read_fields

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ospf_overview import (
        ShowOspfOverviewResultWithNulls,
    )


class AreaOverview(TypedDict, total=False):
    """Area configuration and router counts."""

    stub_type: str
    auth_type: str
    area_border_routers: int
    as_boundary_routers: int
    neighbors_up: int


class TopologyOverview(TypedDict):
    """SPF counters and timers for one topology."""

    topology_id: str
    prefix_export_count: NotRequired[int]
    full_spf_runs: NotRequired[int]
    spf_delay_seconds: NotRequired[float]
    spf_holddown_seconds: NotRequired[int]
    spf_rapid_runs: NotRequired[int]
    backup_spf: NotRequired[str]


class InstanceOverview(TypedDict, total=False):
    """Routing instance settings, areas, and topologies."""

    router_id: str
    route_table_index: int
    configured_overload: bool
    overload_expires_in_seconds: int
    as_boundary_router: bool
    lsa_refresh_time_minutes: int
    traffic_engineering: bool
    spring: str
    srgb_start_label: int
    srgb_index_range: int
    srgb_block_allocation: str
    srgb_start_index: int
    srgb_size: int
    label_range_start: int
    label_range_end: int
    node_segments: str
    ipv4_index: int
    post_convergence_backup: str
    max_labels: int
    max_spf: int
    max_ecmp_backup: int
    areas: dict[AreaId, AreaOverview]
    topologies: dict[TopologyName, TopologyOverview]


class ShowOspfOverviewResult(TypedDict):
    """OSPF status by routing instance."""

    instances: dict[InstanceName, InstanceOverview]


_NUMBERS = {
    "route_table_index",
    "lsa_refresh_time_minutes",
    "srgb_start_label",
    "srgb_index_range",
    "srgb_start_index",
    "srgb_size",
    "label_range_start",
    "label_range_end",
    "ipv4_index",
    "max_labels",
    "max_spf",
    "max_ecmp_backup",
    "area_border_routers",
    "as_boundary_routers",
    "neighbors_up",
    "prefix_export_count",
    "full_spf_runs",
}
_INSTANCE = (
    re.compile(r"Router ID: (?P<router_id>\S+)"),
    re.compile(rf"Route table index: (?P<route_table_index>{NUMBER})"),
    re.compile(rf"LSA refresh time: (?P<lsa_refresh_time_minutes>{NUMBER}) minutes"),
    re.compile(r"SPRING: (?P<spring>.+)"),
    re.compile(
        rf"SRGB Start-Label : (?P<srgb_start_label>{NUMBER}), "
        rf"SRGB Index-Range : (?P<srgb_index_range>{NUMBER})"
    ),
    re.compile(r"SRGB Block Allocation: (?P<srgb_block_allocation>.+)"),
    re.compile(
        rf"SRGB Start Index : (?P<srgb_start_index>{NUMBER}), "
        rf"SRGB Size : (?P<srgb_size>{NUMBER}), Label-Range: "
        rf"\[ (?P<label_range_start>{NUMBER}), (?P<label_range_end>{NUMBER}) \]"
    ),
    re.compile(r"Node Segments: (?P<node_segments>.+)"),
    re.compile(rf"Ipv4 Index : (?P<ipv4_index>{NUMBER})"),
    re.compile(r"Post Convergence Backup: (?P<post_convergence_backup>.+)"),
    re.compile(
        rf"Max labels: (?P<max_labels>{NUMBER}), Max spf: (?P<max_spf>{NUMBER}), "
        rf"Max Ecmp Backup: (?P<max_ecmp_backup>{NUMBER})"
    ),
)
_AREA = (
    re.compile(r"Stub type: (?P<stub_type>.+)"),
    re.compile(r"Authentication Type: (?P<auth_type>.+)"),
    re.compile(
        rf"Area border routers: (?P<area_border_routers>{NUMBER}), "
        rf"AS boundary routers: (?P<as_boundary_routers>{NUMBER})"
    ),
    re.compile(rf"Up \(in full state\): (?P<neighbors_up>{NUMBER})"),
)
_TOPOLOGY = (
    re.compile(rf"Prefix export count: (?P<prefix_export_count>{NUMBER})"),
    re.compile(rf"Full SPF runs: (?P<full_spf_runs>{NUMBER})"),
    re.compile(r"Backup SPF: (?P<backup_spf>.+)"),
)
_SPF = re.compile(
    rf"SPF delay: (\d+\.\d+|{NUMBER}) sec, SPF holddown: ({NUMBER}) sec, "
    rf"SPF rapid runs: ({NUMBER})"
)


def _settings(instance: InstanceOverview, line: str) -> None:
    if line == "Traffic engineering" and "traffic_engineering" in instance:
        raise ValueError(f"Duplicate setting: {line}")
    if line == "AS boundary router" and "as_boundary_router" in instance:
        raise ValueError(f"Duplicate setting: {line}")
    if line == "Traffic engineering":
        instance["traffic_engineering"] = True
    elif line == "AS boundary router":
        instance["as_boundary_router"] = True
    elif match := re.fullmatch(
        rf"Configured overload, expires in ({NUMBER}) seconds", line
    ):
        if "configured_overload" in instance:
            raise ValueError(f"Duplicate overload: {line}")
        instance["configured_overload"] = True
        if match[1].isdecimal():
            instance["overload_expires_in_seconds"] = int(match[1])
    elif line != "SRGB Config Range :" and not read_fields(
        instance, line, _INSTANCE, _NUMBERS
    ):
        raise ValueError(f"Unexpected OSPF setting: {line}")


def _topology(topology: TopologyOverview, line: str) -> None:
    if match := _SPF.fullmatch(line):
        if topology.keys() & {
            "spf_delay_seconds",
            "spf_holddown_seconds",
            "spf_rapid_runs",
        }:
            raise ValueError(f"Duplicate SPF timers: {line}")
        if match[1][0].isdecimal():
            topology["spf_delay_seconds"] = float(match[1])
        if match[2].isdecimal():
            topology["spf_holddown_seconds"] = int(match[2])
        if match[3].isdecimal():
            topology["spf_rapid_runs"] = int(match[3])
    elif not read_fields(topology, line, _TOPOLOGY, _NUMBERS):
        raise ValueError(f"Unexpected topology detail: {line}")


@register(OS.JUNIPER_JUNOS, "show ospf3 overview extensive")
@register(OS.JUNIPER_JUNOS, "show ospf3 overview")
@register(OS.JUNIPER_JUNOS, "show ospf overview extensive")
@register(OS.JUNIPER_JUNOS, "show ospf overview")
class ShowOspfOverviewParser(
    BaseParser[ShowOspfOverviewResult, "ShowOspfOverviewResultWithNulls"]
):
    """Parse Junos OSPF and OSPF3 overviews."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowOspfOverviewResult:
        """Read each instance and its area and topology sections."""
        instances: dict[str, InstanceOverview] = {}
        instance = area = topology = None
        for line in lines(output):
            if match := re.fullmatch(r"Instance: (\S+)", line):
                instance = insert(instances, match[1], InstanceOverview(), line)
                area = topology = None
            elif instance is None:
                raise ValueError(f"Missing OSPF instance before {line}")
            elif match := re.fullmatch(r"Area: (\S+)", line):
                area = insert(
                    instance.setdefault("areas", {}), match[1], AreaOverview(), line
                )
                topology = None
            elif match := re.fullmatch(r"Topology: (\S+) \(ID (\d+)\)", line):
                topology = TopologyOverview(topology_id=match[2])
                insert(instance.setdefault("topologies", {}), match[1], topology, line)
            elif topology is not None:
                _topology(topology, line)
            elif area is not None:
                if line != "Neighbors" and not read_fields(area, line, _AREA, _NUMBERS):
                    raise ValueError(f"Unexpected area detail: {line}")
            else:
                _settings(instance, line)
        if not instances or not all(instances.values()):
            raise ValueError("Missing OSPF instance details")
        return {"instances": instances}
