"""Parser for 'show pim ipv4 interface' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pim_ipv4_interface import (
        ShowPimIpv4InterfaceResultWithNulls,
    )


class PimIpv4InterfaceEntry(TypedDict):
    """Schema for a single PIM IPv4 interface entry."""

    address: str
    pim_enabled: bool
    neighbor_count: int
    hello_interval: int
    dr_priority: int
    dr_address: Annotated[
        str, SchemaDoc("DR address, `this system` or `not elected`, as printed.")
    ]


class ShowPimIpv4InterfaceResult(TypedDict):
    """Schema for 'show pim ipv4 interface' parsed output on IOS-XR."""

    vrfs: dict[VrfName, dict[InterfaceName, PimIpv4InterfaceEntry]]


# VRF section header: "PIM interfaces in VRF <name>"
_VRF_HEADER_PATTERN = re.compile(r"^PIM interfaces in VRF\s+(?P<vrf>\S+)\s*$")

# Data row pattern for IOS-XR show pim ipv4 interface:
# 192.0.2.1             BVI10                         on   11    30     1     192.0.2.2
_INTERFACE_PATTERN = re.compile(
    rf"^(?P<address>{IPV4_ADDRESS})\s+"
    r"(?P<interface>\S+)\s+"
    r"(?P<pim_enabled>on|off)\s+"
    r"(?P<neighbor_count>\d+)\s+"
    r"(?P<hello_interval>\d+)\s+"
    r"(?P<dr_priority>\d+)\s+"
    rf"(?P<dr_address>{IPV4_ADDRESS}|this system|not elected)\s*$"
)
_ROW_START = re.compile(rf"{IPV4_ADDRESS}\s")


@register(OS.CISCO_IOSXR, "show pim ipv4 interface")
class ShowPimIpv4InterfaceParser(
    BaseParser["ShowPimIpv4InterfaceResult", "ShowPimIpv4InterfaceResultWithNulls"]
):
    """Parser for 'show pim ipv4 interface' command on IOS-XR.

    Parses PIM IPv4 interface information including neighbor counts,
    hello intervals, DR priority, and designated router address.
    Results are grouped by VRF, then keyed by canonical interface name.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> "ShowPimIpv4InterfaceResult":
        """Parse 'show pim ipv4 interface' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed PIM interface data grouped by VRF, then keyed by
            canonical interface name.

        Raises:
            ValueError: If a row is unrecognized or precedes its VRF heading, or no
                rows are found.
        """
        vrfs: dict[str, dict[str, PimIpv4InterfaceEntry]] = {}
        current_vrf: str | None = None

        for line in output.splitlines():
            stripped = line.strip()

            vrf_match = _VRF_HEADER_PATTERN.match(stripped)
            if vrf_match is not None:
                current_vrf = vrf_match.group("vrf")
                vrfs.setdefault(current_vrf, {})
                continue

            row_match = _INTERFACE_PATTERN.match(stripped)
            if row_match is None:
                if _ROW_START.match(stripped):
                    msg = f"Unrecognized PIM interface row: {stripped}"
                    raise ValueError(msg)
                continue

            if current_vrf is None:
                raise ValueError("PIM interface row before VRF heading")

            interface = canonical_interface_name(
                row_match.group("interface"),
                os=OS.CISCO_IOSXR,
            )
            vrfs[current_vrf][interface] = PimIpv4InterfaceEntry(
                address=row_match.group("address"),
                pim_enabled=row_match.group("pim_enabled") == "on",
                neighbor_count=int(row_match.group("neighbor_count")),
                hello_interval=int(row_match.group("hello_interval")),
                dr_priority=int(row_match.group("dr_priority")),
                dr_address=row_match.group("dr_address"),
            )

        if not any(vrfs.values()):
            msg = "No PIM interfaces found in output"
            raise ValueError(msg)

        return {"vrfs": vrfs}
