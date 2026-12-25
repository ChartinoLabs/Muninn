"""Parse 'show nve interface <interface> detail' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._fabric import Field, blocks, boolean, insert, interface, read_fields, reported

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_nve_interface_detail import (
        ShowNveInterfaceDetailResultWithNulls,
    )


class TunnelSource(TypedDict):
    """Source or anycast interface with the printed address roles."""

    interface: str
    primary: NotRequired[str]
    secondary: NotRequired[str]


class BorderGateway(TypedDict):
    """Multisite border gateway interface and state."""

    interface: str
    ip: NotRequired[str]
    admin: NotRequired[str]
    oper: NotRequired[str]


class NveInterface(TypedDict):
    """NVE interface status, learning, timers, and multisite configuration."""

    state: NotRequired[str]
    encapsulation: NotRequired[str]
    vpc_capability: NotRequired[str]
    vpc_notification: NotRequired[str]
    local_router_mac: NotRequired[str]
    host_learning_mode: NotRequired[str]
    source_interface: NotRequired[TunnelSource]
    anycast_interface: NotRequired[TunnelSource]
    source_interface_state: NotRequired[str]
    anycast_interface_state: NotRequired[str]
    ir_capability_mode: NotRequired[str]
    virtual_rmac_advertisement: NotRequired[bool]
    nve_flags: NotRequired[str]
    interface_handle: NotRequired[str]
    source_interface_hold_down_time: NotRequired[int]
    source_interface_hold_up_time: NotRequired[int]
    remaining_hold_down_time_seconds: NotRequired[int]
    virtual_router_mac: NotRequired[str]
    virtual_router_mac_re_origination: NotRequired[str]
    interface_state: NotRequired[str]
    unknown_peer_forwarding: NotRequired[str]
    downstream_vni_config_mode: NotRequired[str]
    src_node_last_notification_sent: NotRequired[str]
    mcast_src_node_last_notification_sent: NotRequired[str]
    multisite_src_node_last_notification_sent: NotRequired[str]
    fabric_convergence_time_seconds: NotRequired[int]
    fabric_convergence_time_left_seconds: NotRequired[int]
    multisite_delay_restore_time_seconds: NotRequired[int]
    multisite_delay_restore_time_left_seconds: NotRequired[int]
    multisite_dci_advertise_pip_configured: NotRequired[bool]
    multisite_fabric_advertise_pip_l3_configured: NotRequired[bool]
    multisite_bgw_interface: NotRequired[BorderGateway]
    multisite_bgw_oper_down_reason: NotRequired[str]


class ShowNveInterfaceDetailResult(TypedDict):
    """NVE details by interface name."""

    interfaces: dict[InterfaceName, NveInterface]


def _interface_fields(value: str, labels: tuple[str, ...]) -> dict[str, object]:
    """Read labeled attributes in parentheses without splitting IPv6 addresses."""
    match = re.fullmatch(r"(\S+)(?: \((.+)\))?", value)
    if not match:
        raise ValueError(value)
    fields = {label: (label, str) for label in labels}
    result = read_fields(match[2].split(",") if match[2] else [], fields)
    result["interface"] = interface(match[1])
    return result


def _source(value: str) -> TunnelSource:
    return cast(TunnelSource, _interface_fields(value, ("primary", "secondary")))


def _bgw(value: str) -> BorderGateway:
    return cast(BorderGateway, _interface_fields(value, ("ip", "admin", "oper")))


def _seconds(value: str) -> int | None:
    number = value.removesuffix(" seconds").strip()
    return int(number) if reported(number) else None


_FIELDS: dict[str, Field] = {
    "VPC Capability": ("vpc_capability", str),
    "Local Router MAC": ("local_router_mac", str),
    "Host Learning Mode": ("host_learning_mode", str),
    "Source-Interface": ("source_interface", _source),
    "Anycast-Interface": ("anycast_interface", _source),
    "Source Interface State": ("source_interface_state", str),
    "Anycast Interface State": ("anycast_interface_state", str),
    "IR Capability Mode": ("ir_capability_mode", str),
    "Virtual RMAC Advertisement": ("virtual_rmac_advertisement", boolean),
    "NVE Flags": ("nve_flags", str),
    "Interface Handle": ("interface_handle", str),
    "Source Interface hold-down-time": ("source_interface_hold_down_time", int),
    "Source Interface hold-up-time": ("source_interface_hold_up_time", int),
    "Remaining hold-down time": ("remaining_hold_down_time_seconds", _seconds),
    "Virtual Router MAC": ("virtual_router_mac", str),
    "Virtual Router MAC Re-origination": ("virtual_router_mac_re_origination", str),
    "Interface state": ("interface_state", str),
    "unknown-peer-forwarding": ("unknown_peer_forwarding", str),
    "down-stream vni config mode": ("downstream_vni_config_mode", str),
    "Nve Src node last notif sent": ("src_node_last_notification_sent", str),
    "Nve Mcast Src node last notif sent": (
        "mcast_src_node_last_notification_sent",
        str,
    ),
    "Nve MultiSite Src node last notif sent": (
        "multisite_src_node_last_notification_sent",
        str,
    ),
    "Fabric convergence time": ("fabric_convergence_time_seconds", _seconds),
    "Fabric convergence time left": ("fabric_convergence_time_left_seconds", _seconds),
    "Multisite delay-restore time": ("multisite_delay_restore_time_seconds", _seconds),
    "Multisite delay-restore time left": (
        "multisite_delay_restore_time_left_seconds",
        _seconds,
    ),
    "Multisite dci-advertise-pip configured": (
        "multisite_dci_advertise_pip_configured",
        boolean,
    ),
    "Multisite fabric-advertise-pip l3 configured": (
        "multisite_fabric_advertise_pip_l3_configured",
        boolean,
    ),
    "Multisite bgw-if": ("multisite_bgw_interface", _bgw),
    "Multisite bgw-if oper down reason": ("multisite_bgw_oper_down_reason", str),
}


@register(
    OS.CISCO_NXOS,
    r"show nve interface (?P<interface>nve\s?\d+) detail",
    doc_template="show nve interface <interface> detail",
)
class ShowNveInterfaceDetailParser(
    BaseParser[ShowNveInterfaceDetailResult, "ShowNveInterfaceDetailResultWithNulls"]
):
    """Parse 'show nve interface <interface> detail' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.VXLAN, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowNveInterfaceDetailResult:
        """Separate the operational state in the header from the interface state."""
        interfaces: dict[str, NveInterface] = {}
        for header, lines in blocks(output, "Interface:"):
            match = re.fullmatch(
                r"Interface: (\S+), State: (.+?), encapsulation: (\S+)", header
            )
            if not match:
                raise ValueError(f"Invalid NVE header: {header}")
            fields = read_fields(lines, _FIELDS)
            entry = cast(NveInterface, fields)
            if reported(match[2]):
                entry["state"] = match[2]
            if reported(match[3]):
                entry["encapsulation"] = match[3]
            if capability := entry.get("vpc_capability"):
                if parts := re.fullmatch(r"(.+?) \[(.+)\]", capability):
                    del entry["vpc_capability"]
                    if reported(parts[1]):
                        entry["vpc_capability"] = parts[1]
                    if reported(parts[2]):
                        entry["vpc_notification"] = parts[2]
            insert(interfaces, interface(match[1]), entry, header)
        return ShowNveInterfaceDetailResult(interfaces=interfaces)
