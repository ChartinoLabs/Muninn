"""Parse 'show ip igmp snooping' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._multicast import (
    blocks,
    fields,
    insert,
    interface,
    lines,
    present,
)
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_igmp_snooping import (
        ShowIpIgmpSnoopingResultWithNulls,
    )


class Settings(TypedDict, total=False):
    """Snooping settings shared by global and VLAN sections."""

    igmp_snooping: str
    optimised_multicast_flood: str
    igmpv1_v2_report_suppression: str
    igmpv3_report_suppression: str
    link_local_groups_suppression: str


class GlobalSettings(Settings, total=False):
    """Global IGMP snooping settings."""

    vpc_multicast_optimization: str


class VlanSettings(Settings, total=False):
    """Per-VLAN querier, router port, and forwarding settings."""

    igmp_source_ip_proxy: str
    lookup_mode: str
    querier: str
    querier_address: str
    querier_version: int
    querier_interface: str
    querier_interval_seconds: int
    querier_last_member_query_interval_seconds: int
    querier_robustness: int
    switch_querier: str
    switch_querier_address: str
    switch_querier_status: str
    igmp_explicit_tracking: str
    igmpv3_explicit_tracking: str
    igmpv2_fast_leave: str
    router_port_detection: list[str]
    router_port_count: int
    group_count: int
    vpc_function: str
    active_ports: list[str]
    report_flooding: str
    report_flooding_interfaces: list[str]
    use_group_address_for_proxy_leaves: str


class ShowIpIgmpSnoopingResult(TypedDict, total=False):
    """Global snooping configuration and VLAN tables."""

    global_settings: GlobalSettings
    vlans: dict[VlanId, VlanSettings]


_HEADER = re.compile(
    r"Global IGMP Snooping Information:|IGMP Snooping information for vlan (\d+)"
)
_SETTINGS = (
    re.compile(r"IGMP [Ss]nooping (?P<igmp_snooping>\S+)"),
    re.compile(r"Optimised Multicast Flood \(OMF\) (?P<optimised_multicast_flood>\S+)"),
    re.compile(
        r"IGMPv1/v2 Report [Ss]uppression (?P<igmpv1_v2_report_suppression>\S+)"
    ),
    re.compile(r"IGMPv3 Report [Ss]uppression (?P<igmpv3_report_suppression>\S+)"),
    re.compile(
        r"Link Local Groups [Ss]uppression (?P<link_local_groups_suppression>\S+)"
    ),
)
_GLOBAL = (
    *_SETTINGS,
    re.compile(r"VPC Multicast optimization (?P<vpc_multicast_optimization>\S+)"),
)
_VLAN = (
    *_SETTINGS,
    re.compile(r"IGMP source IP proxy (?P<igmp_source_ip_proxy>\S+)"),
    re.compile(r"Lookup mode: (?P<lookup_mode>\S+)"),
    re.compile(
        r"IGMP querier (?P<querier>[^,]+)(?:, address: (?P<querier_address>\S+), "
        r"version: (?P<querier_version>[^,]+)(?:, i/f (?P<querier_interface>\S+))?)?"
    ),
    re.compile(r"Querier interval: (?P<querier_interval_seconds>\S+) secs"),
    re.compile(
        r"Querier last member query interval: "
        r"(?P<querier_last_member_query_interval_seconds>\S+) secs"
    ),
    re.compile(r"Querier robustness: (?P<querier_robustness>\S+)"),
    re.compile(
        r"Switch-querier (?P<switch_querier>[^,]+)"
        r"(?:, address (?P<switch_querier_address>\S+), "
        r"currently (?P<switch_querier_status>.+))?"
    ),
    re.compile(r"IGMP Explicit tracking (?P<igmp_explicit_tracking>\S+)"),
    re.compile(r"IGMPv3 Explicit tracking (?P<igmpv3_explicit_tracking>\S+)"),
    re.compile(r"IGMPv2 Fast leave (?P<igmpv2_fast_leave>\S+)"),
    re.compile(r"Number of router-ports: (?P<router_port_count>\S+)"),
    re.compile(r"Number of groups: (?P<group_count>\S+)"),
    re.compile(r"VLAN vPC function (?P<vpc_function>\S+)"),
    re.compile(r"Report Flooding: (?P<report_flooding>\S+)"),
    re.compile(
        r"Use Group Address for Proxy Leaves: "
        r"(?P<use_group_address_for_proxy_leaves>\S+)"
    ),
)
_NUMBERS = {name for name, hint in VlanSettings.__annotations__.items() if hint is int}


def _ports(value: str) -> list[str]:
    if not all(INTERFACE_NAME_RE.fullmatch(port) for port in value.split()):
        raise ValueError(f"Invalid snooping ports: {value}")
    return [interface(port) for port in value.split()]


def _vlan(rows: list[str]) -> VlanSettings:
    entry: dict[str, object] = {}
    ports: list[str] | None = None
    for raw in rows:
        line = raw.strip()
        if fields(entry, line, _VLAN, _NUMBERS):
            ports = None
        elif line == "Active ports:":
            ports = []
            insert(entry, "active_ports", ports, line)
        elif line.startswith("Interfaces for Report Flooding: "):
            ports = None
            value = line.partition(": ")[2]
            if present(value):
                insert(entry, "report_flooding_interfaces", _ports(value), line)
        elif line.startswith("Router port detection using "):
            ports = None
            methods = line.removeprefix("Router port detection using ").split(", ")
            insert(entry, "router_port_detection", methods, line)
        elif ports is not None:
            ports.extend(_ports(line))
        else:
            raise ValueError(f"Invalid snooping detail: {line}")
    if "querier_interface" in entry:
        entry["querier_interface"] = interface(str(entry["querier_interface"]))
    return cast(VlanSettings, entry)


@register(OS.CISCO_NXOS, "show ip igmp snooping")
class ShowIpIgmpSnoopingParser(
    BaseParser[ShowIpIgmpSnoopingResult, "ShowIpIgmpSnoopingResultWithNulls"]
):
    """Parse 'show ip igmp snooping' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MULTICAST, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingResult:
        """Parse 'show ip igmp snooping' output."""
        result: ShowIpIgmpSnoopingResult = {}
        for header, rows in blocks(lines(output), _HEADER):
            if header[1]:
                insert(
                    result.setdefault("vlans", {}), header[1], _vlan(rows), header[0]
                )
            else:
                if "global_settings" in result:
                    raise ValueError(f"Duplicate section: {header[0]}")
                settings: dict[str, object] = {}
                for line in rows:
                    if not fields(settings, line.strip(), _GLOBAL):
                        raise ValueError(f"Invalid global snooping setting: {line}")
                result["global_settings"] = cast(GlobalSettings, settings)
        if not result:
            raise ValueError("No IGMP snooping information")
        return result
