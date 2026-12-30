"""Parse IOS-XE 'show l2vpn evpn vpws vc preferred-path' output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import add, cells, interface, present, wrapped_rows
from muninn.parsers.iosxe._l2route import table
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import Evi, InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_vpws_vc_preferred_path import (
        ShowL2vpnEvpnVpwsVcPreferredPathResultWithNulls,
    )


class PreferredPath(TypedDict):
    """Service instance IDs, name, and status for a tunnel."""

    source: NotRequired[int]
    target: NotRequired[int]
    name: NotRequired[str]
    status: NotRequired[str]


class ShowL2vpnEvpnVpwsVcPreferredPathResult(TypedDict):
    """Preferred paths by EVPN ID and tunnel interface."""

    virtual_circuits: dict[Evi, dict[InterfaceName, PreferredPath]]


@register(OS.CISCO_IOSXE, "show l2vpn evpn vpws vc preferred-path")
class ShowL2vpnEvpnVpwsVcPreferredPathParser(
    BaseParser[
        ShowL2vpnEvpnVpwsVcPreferredPathResult,
        "ShowL2vpnEvpnVpwsVcPreferredPathResultWithNulls",
    ]
):
    """Parse VPWS preferred paths."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN, ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnVpwsVcPreferredPathResult:
        """Read VPWS preferred paths."""
        result = ShowL2vpnEvpnVpwsVcPreferredPathResult(virtual_circuits={})
        rows = table(output, "Tunnel EVPN ID Source Target Name Status", cls.command)
        for line, starts in wrapped_rows(rows, 1, 5):
            try:
                port, evi, source, target, name, status = cells(line, starts)
                if len(name.split()) > 1 and present(name):
                    port, evi, source, target, name, status = line.split(maxsplit=5)
                if not INTERFACE_NAME_RE.fullmatch(port) or not evi.isdecimal():
                    raise ValueError
                entry = PreferredPath()
                if present(source):
                    entry["source"] = int(source)
                if present(target):
                    entry["target"] = int(target)
                if present(name):
                    entry["name"] = name
                if present(status):
                    entry["status"] = status
            except ValueError as exc:
                raise ValueError(f"Invalid preferred path: {line}") from exc
            tunnels = result["virtual_circuits"].setdefault(evi, {})
            add(tunnels, interface(port), entry, line)
        return result
