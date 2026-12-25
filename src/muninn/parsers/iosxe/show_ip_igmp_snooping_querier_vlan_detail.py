"""Parse IOS-XE show ip igmp snooping querier vlan <vlan> detail."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._igmp_snooping import (
    FieldMap,
    port_name,
    sections,
    settings,
    unset,
)
from muninn.patterns import IPV4_ADDRESS_RE
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_igmp_snooping_querier_vlan_detail import (
        ShowIpIgmpSnoopingQuerierVlanDetailResultWithNulls,
    )


class Querier(TypedDict, total=False):
    """Querier information preceding the switch settings."""

    ip_address: str
    igmp_version: str
    port: str
    max_response_time_seconds: int


class Settings(TypedDict, total=False):
    """Global and per-VLAN switch querier settings."""

    admin_state: str
    admin_version: int
    source_ip_address: str
    query_interval_seconds: int
    max_response_time_seconds: int
    querier_timeout_seconds: int
    tcn_query_count: int
    tcn_query_interval_seconds: int


class VlanStatus(Settings, total=False):
    """VLAN settings, election, and operational status."""

    elected_querier: str
    elected_querier_local: bool
    state_inherited: bool
    operational_state: str
    operational_version: int
    tcn_query_pending_count: int


class ShowIpIgmpSnoopingQuerierVlanDetailResult(TypedDict):
    """Querier details and status by scope."""

    querier: NotRequired[Querier]
    global_settings: NotRequired[Settings]
    vlans: dict[VlanId, VlanStatus]


def _address(value: str) -> str:
    if not IPV4_ADDRESS_RE.fullmatch(value):
        raise ValueError(f"Invalid IPv4 address: {value}")
    return value


def _seconds(value: str) -> int | None:
    if not value.endswith("s"):
        raise ValueError(f"Invalid response time: {value}")
    seconds = value.removesuffix("s").strip()
    if seconds and unset(seconds):
        return None
    return int(seconds)


_QUERIER: FieldMap = {
    "IP address": ("ip_address", _address),
    "IGMP version": ("igmp_version", str),
    "Port": ("port", port_name),
    "Max response time": ("max_response_time_seconds", _seconds),
}
_GLOBAL: FieldMap = {
    "admin state": ("admin_state", str),
    "admin version": ("admin_version", int),
    "source IP address": ("source_ip_address", _address),
    "query-interval (sec)": ("query_interval_seconds", int),
    "max-response-time (sec)": ("max_response_time_seconds", int),
    "querier-timeout (sec)": ("querier_timeout_seconds", int),
    "tcn query count": ("tcn_query_count", int),
    "tcn query interval (sec)": ("tcn_query_interval_seconds", int),
}
_VLAN: FieldMap = {
    **_GLOBAL,
    "operational state": ("operational_state", str),
    "operational version": ("operational_version", int),
    "tcn query pending count": ("tcn_query_pending_count", int),
}
_ELECTED = re.compile(r"elected querier is (.+?)( \(this switch querier\))?")


def _vlan_status(lines: list[str]) -> VlanStatus:
    election = _ELECTED.fullmatch(lines[0]) if lines else None
    status = cast(VlanStatus, settings(lines[1:] if election else lines, _VLAN))
    if election and not unset(election[1]):
        if not IPV4_ADDRESS_RE.fullmatch(election[1]):
            raise ValueError(f"Invalid elected querier: {lines[0]}")
        status["elected_querier"] = election[1]
    if election and election[2]:
        status["elected_querier_local"] = True
    inherited = " (state inherited)"
    if status.get("admin_state", "").endswith(inherited):
        state = status.pop("admin_state").removesuffix(inherited).strip()
        if not unset(state):
            status["admin_state"] = state
        status["state_inherited"] = True
    return status


@register(
    OS.CISCO_IOSXE,
    r"show ip igmp snooping querier vlan (?P<vlan>\d+) detail",
    doc_template="show ip igmp snooping querier vlan <vlan> detail",
)
class ShowIpIgmpSnoopingQuerierVlanDetailParser(
    BaseParser[
        ShowIpIgmpSnoopingQuerierVlanDetailResult,
        "ShowIpIgmpSnoopingQuerierVlanDetailResultWithNulls",
    ]
):
    """Parse switch querier status for a VLAN."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpSnoopingQuerierVlanDetailResult:
        """Keep the elected querier separate from the switch configuration."""
        intro, global_lines, vlan_lines = sections(
            command_body(output, r"show ip igmp snooping querier vlan \d+ detail"),
            global_heading="Global IGMP switch querier status",
            vlan_heading=r"Vlan (\d+):\s+IGMP switch querier status",
        )
        querier = settings(intro, _QUERIER)
        global_settings = settings(global_lines, _GLOBAL)
        vlans = {vlan: _vlan_status(lines) for vlan, lines in vlan_lines.items()}
        if not any(vlans.values()):
            raise ValueError("No VLAN querier status found")
        result = ShowIpIgmpSnoopingQuerierVlanDetailResult(vlans=vlans)
        if querier:
            result["querier"] = cast(Querier, querier)
        if global_settings:
            result["global_settings"] = cast(Settings, global_settings)
        return result
