"""Parse IOS-XE 'show l2vpn evpn multicast' output."""

import re
from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._evpn import (
    add,
    cells,
    interface,
    lines,
    present,
    wrapped_rows,
)
from muninn.parsers.iosxe._l2route import table
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import Evi, GroupAddress, SchemaDoc, SourceAddress, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_l2vpn_evpn_multicast import (
        ShowL2vpnEvpnMulticastResultWithNulls,
    )


Origin = Annotated[str, SchemaDoc("Local interface or remote originator IP address.")]


class Membership(TypedDict):
    """Protocol version and any source filter."""

    version: NotRequired[str]
    filter: NotRequired[str]


class ShowL2vpnEvpnMulticastResult(TypedDict):
    """Memberships by EVI, VLAN, origin, group, and source."""

    evis: dict[
        Evi,
        dict[VlanId, dict[Origin, dict[GroupAddress, dict[SourceAddress, Membership]]]],
    ]


_ROW = re.compile(r"(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\((\S+),\s*(\S+)\)")


def _membership(
    line: str, starts: list[int], *, local: bool
) -> tuple[str, str, str, str, str, Membership]:
    match = _ROW.fullmatch(line.strip())
    if not match:
        # A blank version or filter must keep its place ahead of the address pair.
        padded = " ".join(value or "-" for value in cells(line, starts))
        match = _ROW.fullmatch(padded)
    if not match:
        raise ValueError(f"Invalid membership: {line}")
    evi, vlan, origin, version, mode, source, group = match.groups()
    if local:
        if not INTERFACE_NAME_RE.fullmatch(origin):
            raise ValueError(f"Invalid interface: {line}")
        origin = interface(origin)
    try:
        if not local:
            ip_address(origin)
        if source != "*":
            ip_address(source)
        ip_address(group)
    except ValueError as exc:
        raise ValueError(f"Invalid multicast address: {line}") from exc
    entry = Membership()
    if present(version):
        entry["version"] = version
    if present(mode):
        entry["filter"] = mode
    return evi, vlan, origin, group, source, entry


@register(OS.CISCO_IOSXE, "show l2vpn evpn multicast remote")
@register(OS.CISCO_IOSXE, "show l2vpn evpn multicast local")
class ShowL2vpnEvpnMulticastParser(
    BaseParser[ShowL2vpnEvpnMulticastResult, "ShowL2vpnEvpnMulticastResultWithNulls"]
):
    """Parse local and remote multicast memberships."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.L2VPN, ParserTag.MULTICAST}
    )

    @classmethod
    def parse(cls, output: str) -> ShowL2vpnEvpnMulticastResult:
        """Read local and remote multicast memberships."""
        result = ShowL2vpnEvpnMulticastResult(evis={})
        header = " ".join(next(lines(output), "").split())
        local = header == "EVI VLAN Interface Version Filter (Source, Group)"
        if not local and header != "EVI VLAN Originator Version Filter (Source, Group)":
            raise ValueError(f"Invalid multicast header: {header}")
        for line, starts in wrapped_rows(table(output, header, cls.command), 3):
            evi, vlan, origin, group, source, entry = _membership(
                line, starts, local=local
            )
            origins = result["evis"].setdefault(evi, {}).setdefault(vlan, {})
            sources = origins.setdefault(origin, {}).setdefault(group, {})
            add(sources, source, entry, line)
        return result
