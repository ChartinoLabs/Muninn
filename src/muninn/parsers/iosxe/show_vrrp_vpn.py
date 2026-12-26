"""Parse IOS-XE 'show vrrp vpn <vpn>' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._timing import Fields, add, blocks, interface, lines, present
from .show_vrrp import VrrpGroup

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vrrp_vpn import ShowVrrpVpnResultWithNulls


VpnId = Annotated[str, SchemaDoc("VPN ID.")]


class VrrpVpnGroup(TypedDict, total=False):
    """Priorities, status, and timers for a VRRP group."""

    virtual_ip_address: str
    virtual_mac_address: str
    priority: int
    real_priority: int
    vrrp_state: str
    omp_state: str
    advertisement_timer: int
    primary_down_timer: int
    last_state_change_time: str


class ShowVrrpVpnResult(TypedDict):
    """VRRP groups by VPN, interface, and group number."""

    vpns: dict[VpnId, dict[InterfaceName, dict[VrrpGroup, VrrpVpnGroup]]]


_FIELDS: Fields = {
    "virtual-ip": ("virtual_ip_address", str),
    "virtual-mac": ("virtual_mac_address", str),
    "priority": ("priority", int),
    "real-priority": ("real_priority", int),
    "vrrp-state": ("vrrp_state", str),
    "omp-state": ("omp_state", str),
    "advertisement-timer": ("advertisement_timer", int),
    "primary-down-timer": ("primary_down_timer", int),
    "last-state-change-time": ("last_state_change_time", str),
}


def _groups(rows: list[str]) -> dict[str, VrrpVpnGroup]:
    groups: dict[str, VrrpVpnGroup] = {}
    for header, body in blocks(rows, r"groups\s+(\d+)"):
        entry: dict[str, object] = {}
        for line in body:
            pair = line.split(maxsplit=1)
            if len(pair) != 2 or pair[0] not in _FIELDS:
                raise ValueError(f"Invalid VRRP row: {line}")
            key, convert = _FIELDS[pair[0]]
            if present(pair[1]):
                try:
                    add(entry, key, convert(pair[1]), line)
                except ValueError as exc:
                    raise ValueError(f"Invalid or repeated VRRP field: {line}") from exc
        if not entry:
            raise ValueError(f"Missing VRRP data: {header[0]}")
        add(groups, header[1], cast(VrrpVpnGroup, entry), header[0])
    if not groups:
        raise ValueError("Missing VRRP groups")
    return groups


@register(
    OS.CISCO_IOSXE,
    r"show vrrp vpn (?P<vpn>\d+)",
    doc_template="show vrrp vpn <vpn>",
)
class ShowVrrpVpnParser(BaseParser[ShowVrrpVpnResult, "ShowVrrpVpnResultWithNulls"]):
    """Parse show vrrp vpn <vpn>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.FHRP, ParserTag.VPN})

    @classmethod
    def parse(cls, output: str) -> ShowVrrpVpnResult:
        """Read the CLI output."""
        result = ShowVrrpVpnResult(vpns={})
        rows = lines(output, r"show vrrp vpn \d+")
        for vpn, body in blocks(rows, r"vrrp vpn (\d+)"):
            interfaces: dict[str, dict[str, VrrpVpnGroup]] = {}
            for header, data in blocks(body, rf"interfaces\s+({INTERFACE_NAME})"):
                add(interfaces, interface(header[1]), _groups(data), header[0])
            if not interfaces:
                raise ValueError(f"Missing VRRP interfaces: {vpn[0]}")
            add(result["vpns"], vpn[1], interfaces, vpn[0])
        if not result["vpns"]:
            raise ValueError("Missing VRRP VPN")
        return result
