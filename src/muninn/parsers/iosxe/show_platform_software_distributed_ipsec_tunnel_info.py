"""Parse IOS-XE distributed IPsec tunnel information."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add, counter_value, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, SwitchNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_distributed_ipsec_tunnel_info import (  # noqa: E501
        ShowPlatformSoftwareDistributedIpsecTunnelInfoResultWithNulls,
    )


Asic = Annotated[str, SchemaDoc("ASIC number within the switch.")]


class AsicEntry(TypedDict, total=False):
    """Tunnel count and platform for a switch ASIC."""

    tunnels: int
    platform: str


class TunnelEntry(TypedDict, total=False):
    """Tunnel identifiers and assigned switch ASIC."""

    if_id: str
    sadb_id: int
    switch_number: int
    asic: int


class ShowPlatformSoftwareDistributedIpsecTunnelInfoResult(TypedDict):
    """Distributed IPsec switch and tunnel management tables."""

    total_asic_count: NotRequired[int]
    switches: dict[SwitchNumber, dict[Asic, AsicEntry]]
    tunnels: NotRequired[dict[InterfaceName, TunnelEntry]]


def _switches(lines: Lines) -> dict[str, dict[str, AsicEntry]]:
    lines.expect("=+")
    lines.expect("SWITCH MANAGEMENT")
    lines.expect("=+")
    lines.expect(r"SW_NUM\s+ASIC\s+# of TUNNELS\s+PLATFORM")
    switches: dict[str, dict[str, AsicEntry]] = {}
    while lines.rows and not lines.next_line.startswith("="):
        row = lines.expect(
            rf"\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*({NUMBER}|)\s*\|\s*([^|]*?)\s*\|"
        )
        entry: AsicEntry = {}
        if (count := counter_value(row[3], row[0])) is not None:
            entry["tunnels"] = count
        if not is_placeholder(row[4]):
            entry["platform"] = row[4]
        add(switches.setdefault(row[1], {}), row[2], entry, row[0])
    if not switches:
        raise ValueError("Missing switch management rows")
    return switches


def _tunnels(lines: Lines) -> dict[str, TunnelEntry]:
    lines.expect("=+")
    lines.expect("TUNNEL MANAGEMENT")
    lines.expect("=+")
    lines.expect(
        r"\|\s*INTERFACE\s*\|\s*IF_ID\s*\|\s*SADB_ID\s*\|\s*SW_NUM\s*\|\s*ASIC\s*\|"
    )
    tunnels: dict[str, TunnelEntry] = {}
    while lines.rows and not lines.next_line.startswith("="):
        row = lines.expect(
            r"\|\s*([^\s|]+)\s*\|\s*([^|]*?)\s*\|" + rf"\s*({NUMBER}|)\s*\|" * 3
        )
        entry: TunnelEntry = {}
        if not is_placeholder(row[2]):
            entry["if_id"] = row[2]
        if (sadb := counter_value(row[3], row[0])) is not None:
            entry["sadb_id"] = sadb
        if (switch := counter_value(row[4], row[0])) is not None:
            entry["switch_number"] = switch
        if (asic := counter_value(row[5], row[0])) is not None:
            entry["asic"] = asic
        add(tunnels, canonical_interface_name(row[1], os=OS.CISCO_IOSXE), entry, row[0])
    lines.expect("=+")
    if not tunnels:
        raise ValueError("Missing tunnel management rows")
    return tunnels


@register(OS.CISCO_IOSXE, "show platform software distributed-ipsec tunnel-info")
class ShowPlatformSoftwareDistributedIpsecTunnelInfoParser(
    BaseParser[
        ShowPlatformSoftwareDistributedIpsecTunnelInfoResult,
        "ShowPlatformSoftwareDistributedIpsecTunnelInfoResultWithNulls",
    ]
):
    """Parse distributed IPsec tunnel information on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareDistributedIpsecTunnelInfoResult:
        """Read switch ASIC counts and the optional per-interface table."""
        lines = Lines(output, "show platform software distributed-ipsec tunnel-info")
        header = lines.expect(rf"IPSEC Total ASIC Count\s*=\s*({NUMBER})")
        result = ShowPlatformSoftwareDistributedIpsecTunnelInfoResult(
            switches=_switches(lines)
        )
        if (count := counter_value(header[1], header[0])) is not None:
            result["total_asic_count"] = count
        if lines.rows:
            result["tunnels"] = _tunnels(lines)
        lines.finish()
        return result
