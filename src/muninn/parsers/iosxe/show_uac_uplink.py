"""Parse IOS-XE configured and selected uplinks by address family."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

from ._fields import blocks, is_placeholder
from ._uac import UplinkStatus, interface, uplink_fields, uplink_status

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_uac_uplink import ShowUacUplinkResultWithNulls


class Uplink(TypedDict):
    """Configured and operational interface, addressing, and gateway details."""

    configured_interface: NotRequired[str]
    configured_default: NotRequired[bool]
    interface: NotRequired[str]
    marker: NotRequired[
        Annotated[str, SchemaDoc("Symbol following the uplink interface.")]
    ]
    ip_address: NotRequired[str]
    type: NotRequired[str]
    svi: NotRequired[str]
    port_used: NotRequired[str]
    gw_ip: NotRequired[str]
    gw_mac: NotRequired[str]
    score: NotRequired[int]
    vrf: NotRequired[str]


class ShowUacUplinkResult(UplinkStatus):
    """Uplink details and reported reachability."""

    address_families: dict[AddressFamily, Uplink]
    uplink_reachable: NotRequired[str]


_INTERFACE = (
    r"Configured (IPv[46]) Uplink interface:\s*(.*?)(\s+\(Default\))?"
    r"|Uplink (IPv[46]) interface:\s*(.*?)(\*)?"
)
_LABELS = {
    "IP Address": "ip_address",
    "Type": "type",
    "SVI": "svi",
    "Port Used": "port_used",
    "GW IP": "gw_ip",
    "GW MAC": "gw_mac",
    "Score": "score",
    "VRF": "vrf",
}


def _uplink(entry: Uplink, header: re.Match[str], lines: list[str]) -> None:
    if header[1]:
        if lines:
            raise ValueError(f"Expected uplink interface: {lines[0]}")
        if not is_placeholder(header[2]):
            entry["configured_interface"] = interface(header[2], header[0])
        if header[3]:
            entry["configured_default"] = True
        return
    if not is_placeholder(header[5]):
        entry["interface"] = interface(header[5], header[0])
    if header[6]:
        entry["marker"] = header[6]
    details = uplink_fields(lines, _LABELS, {"score"})
    if details.get("svi") == "NotApplicable":
        del details["svi"]
    if port := details.pop("port_used", None):
        if port != "NotApplicable":
            entry["port_used"] = interface(str(port), f"Port Used: {port}")
    entry.update(cast(Uplink, details))


@register(OS.CISCO_IOSXE, "show uac uplink")
class ShowUacUplinkParser(
    BaseParser[ShowUacUplinkResult, "ShowUacUplinkResultWithNulls"]
):
    """Parse configured and selected uplinks by address family."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowUacUplinkResult:
        """Read each family even if it has no selected interface."""
        status, lines = uplink_status(output)
        result = ShowUacUplinkResult(**status, address_families={})
        for index, line in enumerate(lines):
            if match := re.fullmatch(r"Uplink Reachable:\s*(.*)", line):
                if index + 1 < len(lines):
                    raise ValueError(
                        f"Unexpected row after reachability: {lines[index + 1]}"
                    )
                if not is_placeholder(match[1]):
                    result["uplink_reachable"] = match[1]
                lines.pop()
                break
        seen = set()
        for header, rows in blocks(lines, _INTERFACE):
            key = (header[1], header[4])
            if key in seen:
                raise ValueError(f"Duplicate uplink: {header[0]}")
            seen.add(key)
            entry = result["address_families"].setdefault(
                header[1] or header[4], Uplink()
            )
            _uplink(entry, header, rows)
        if not result["address_families"]:
            raise ValueError("No UAC uplinks")
        return result
