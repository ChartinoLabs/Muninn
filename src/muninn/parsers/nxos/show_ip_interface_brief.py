"""Parser for 'show ip interface brief' command on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName, VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_interface_brief import (
        ShowIpInterfaceBriefResultWithNulls,
    )


class InterfaceBriefEntry(TypedDict):
    """Schema for a single interface entry."""

    ip_address: str
    protocol_status: str
    link_status: str
    admin_status: str
    prefix_length: NotRequired[int]
    unnumbered_source: NotRequired[str]


class VrfEntry(TypedDict):
    """Schema for a VRF entry."""

    vrf_id: int
    interfaces: dict[InterfaceName, InterfaceBriefEntry]


class ShowIpInterfaceBriefResult(TypedDict):
    """Schema for 'show ip interface brief' parsed output."""

    vrfs: dict[VrfName, VrfEntry]


@register(OS.CISCO_NXOS, "show ip interface brief vrf all")
@register(OS.CISCO_ACI, "show ip interface brief")
@register(OS.CISCO_NXOS, "show ip interface brief")
class ShowIpInterfaceBriefParser(
    BaseParser[ShowIpInterfaceBriefResult, "ShowIpInterfaceBriefResultWithNulls"]
):
    """Parser for 'show ip interface brief' command on NX-OS.

    Parses interface IP addressing and status information organized by VRF.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    # Pattern for VRF header
    # IP Interface Status for VRF "default"(1)
    _VRF_PATTERN = re.compile(
        r'IP Interface Status for VRF "(?P<vrf_name>[^"]+)"\((?P<vrf_id>\d+)\)'
    )

    # Pattern for interface entries
    # Eth1/1               10.1.1.11       protocol-down/link-down/admin-up
    # tunnel-te11          unnumbered      protocol-up/link-up/admin-up
    # ACI switches print the prefix length and "unassigned":
    # vlan12               192.0.2.30/27        protocol-up/link-up/admin-up
    # eth1/51              unassigned           protocol-down/link-down/admin-up
    _INTERFACE_PATTERN = re.compile(
        r"^(?P<interface>\S+)\s+"
        rf"(?P<ip_address>{IPV4_ADDRESS}|unnumbered|unassigned|forward-enabled)"
        r"(?:/(?P<prefix_length>\d{1,2}))?\s+"
        r"protocol-(?P<protocol>[^/\s]+)/link-(?P<link>[^/\s]+)/admin-(?P<admin>[^/\s]+)"
    )

    # Pattern for unnumbered source continuation line
    # (loopback0)
    _UNNUMBERED_SOURCE_PATTERN = re.compile(r"^\s+\((?P<source>\S+)\)\s*$")

    @classmethod
    def _handle_vrf_header(cls, line: str, vrfs: dict[str, VrfEntry]) -> str | None:
        """Match a VRF header and initialize it. Returns VRF name or None."""
        vrf_match = cls._VRF_PATTERN.search(line)
        if not vrf_match:
            return None
        name = vrf_match.group("vrf_name")
        vrfs[name] = VrfEntry(vrf_id=int(vrf_match.group("vrf_id")), interfaces={})
        return name

    @classmethod
    def _handle_interface(
        cls, stripped: str, vrfs: dict[str, VrfEntry], current_vrf: str
    ) -> str | None:
        """Match an interface entry and add it. Returns interface name or None."""
        intf_match = cls._INTERFACE_PATTERN.match(stripped)
        if not intf_match:
            return None
        interface = canonical_interface_name(
            intf_match.group("interface"), os=OS.CISCO_NXOS
        )
        entry: InterfaceBriefEntry = {
            "ip_address": intf_match.group("ip_address"),
            "protocol_status": intf_match.group("protocol").lower(),
            "link_status": intf_match.group("link").lower(),
            "admin_status": intf_match.group("admin").lower(),
        }
        prefix_length = intf_match.group("prefix_length")
        if prefix_length is not None:
            entry["prefix_length"] = int(prefix_length)
        vrfs[current_vrf]["interfaces"][interface] = entry
        return interface

    @classmethod
    def _is_skip_line(cls, stripped: str) -> bool:
        """Check if a line should be skipped."""
        # NX-OS heads the column "IP Address"; ACI switches head it "Address".
        return not stripped or (
            stripped.startswith("Interface") and "Address" in stripped
        )

    @classmethod
    def _handle_unnumbered(
        cls,
        line: str,
        vrfs: dict[str, VrfEntry],
        current_vrf: str,
        last_interface: str,
    ) -> bool:
        """Handle unnumbered source continuation line. Returns True if matched."""
        unnumbered_match = cls._UNNUMBERED_SOURCE_PATTERN.match(line)
        if not unnumbered_match:
            return False
        source = unnumbered_match.group("source")
        vrfs[current_vrf]["interfaces"][last_interface]["unnumbered_source"] = (
            canonical_interface_name(source, os=OS.CISCO_NXOS)
        )
        return True

    @staticmethod
    def _validate_result(vrfs: dict[str, VrfEntry]) -> None:
        """Validate that parsed data contains VRFs and interfaces."""
        if not vrfs:
            msg = "No VRFs found in output"
            raise ValueError(msg)
        total_interfaces = sum(len(v["interfaces"]) for v in vrfs.values())
        if total_interfaces == 0:
            msg = "No interfaces found in output"
            raise ValueError(msg)

    @classmethod
    def parse(cls, output: str) -> ShowIpInterfaceBriefResult:
        """Parse 'show ip interface brief' output on NX-OS.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed interface data organized by VRF.

        Raises:
            ValueError: If no VRFs or interfaces found.
        """
        vrfs: dict[str, VrfEntry] = {}
        current_vrf: str | None = None
        last_interface: str | None = None

        for line in output.splitlines():
            stripped = line.strip()
            if cls._is_skip_line(stripped):
                continue

            vrf_name = cls._handle_vrf_header(line, vrfs)
            if vrf_name is not None:
                current_vrf = vrf_name
                last_interface = None
                continue

            if current_vrf and last_interface:
                if cls._handle_unnumbered(line, vrfs, current_vrf, last_interface):
                    continue

            if current_vrf:
                intf = cls._handle_interface(stripped, vrfs, current_vrf)
                if intf is not None:
                    last_interface = intf

        cls._validate_result(vrfs)
        return ShowIpInterfaceBriefResult(vrfs=vrfs)
