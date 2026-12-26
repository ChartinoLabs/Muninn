"""Parse IOS-XE firewall VRF parameter map bindings."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import NUMBER, Lines
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_firewall_active_vrf_pmap_binding import (  # noqa: E501
        ShowPlatformSoftwareFirewallActiveVrfPmapBindingResultWithNulls,
    )


class VrfBinding(TypedDict, total=False):
    """VRF identifier and inspection parameter map."""

    vrf_id: int
    parameter_map: str


class ShowPlatformSoftwareFirewallActiveVrfPmapBindingResult(TypedDict):
    """Inspection parameter map bindings by VRF name."""

    vrfs: dict[VrfName, VrfBinding]


@register(
    OS.CISCO_IOSXE,
    r"show platform software firewall (?P<processor>fp|rp) active vrf-pmap-binding",
    doc_template="show platform software firewall <processor> active vrf-pmap-binding",
)
class ShowPlatformSoftwareFirewallActiveVrfPmapBindingParser(
    BaseParser[
        ShowPlatformSoftwareFirewallActiveVrfPmapBindingResult,
        "ShowPlatformSoftwareFirewallActiveVrfPmapBindingResultWithNulls",
    ]
):
    """Parse firewall VRF parameter map bindings on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFirewallActiveVrfPmapBindingResult:
        """Read each VRF binding once."""
        lines = Lines(
            output, "show platform software firewall (?:fp|rp) active vrf-pmap-binding"
        )
        lines.expect("Forwarding Manager Firewall VRF and Parameter-Map Binding")
        vrfs: dict[str, VrfBinding] = {}
        while lines.rows:
            row = lines.expect(
                rf"VRF Name:\s*([^,\s]+),\s*VRF ID:\s*{NUMBER},"
                r"\s*Parameter-Map:\s*([^,]*)"
            )
            binding: VrfBinding = {}
            if row[2]:
                binding["vrf_id"] = int(row[2])
            if not is_placeholder(row[3]) and row[3].lower() not in {"(null)", "null"}:
                binding["parameter_map"] = row[3]
            add(vrfs, row[1], binding, row[0])
        if not vrfs:
            raise ValueError("Missing firewall VRF bindings")
        return {"vrfs": vrfs}
