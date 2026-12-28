"""Parser for 'show ip vrf' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import VRF_ARGUMENT
from muninn.registry import register
from muninn.schema import VrfName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_vrf import ShowIpVrfResultWithNulls


class VrfEntry(TypedDict):
    """Schema for a single VRF entry."""

    interfaces: list[str]
    default_rd: NotRequired[str]


class ShowIpVrfResult(TypedDict):
    """Schema for 'show ip vrf' parsed output."""

    vrfs: dict[VrfName, VrfEntry]


@register(
    OS.CISCO_IOSXE,
    rf"show ip vrf (?P<vrf>{VRF_ARGUMENT})",
    doc_template="show ip vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show ip vrf")
class ShowIpVrfParser(BaseParser[ShowIpVrfResult, "ShowIpVrfResultWithNulls"]):
    """Parser for 'show ip vrf' command.

    Parses VRF information including default RD and associated interfaces.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.VRF})

    # Pattern for VRF entries with name and RD
    # Name                         Default RD            Interfaces
    # VRF1                         65000:1               Tu1
    # Mgmt-intf                    <not set>             Gi1
    _VRF_PATTERN = re.compile(
        r"^\s*(?P<name>\S+)\s+"
        r"(?P<default_rd>\S+(?:\s+\S+)?)\s+"
        r"(?P<interface>\S+)$"
    )

    # Pattern for continuation lines (just interface names)
    _CONTINUATION_PATTERN = re.compile(r"^\s+(?P<interface>\S+)\s*$")

    @classmethod
    def _is_skip_line(cls, line: str) -> bool:
        """Check if a line should be skipped (header, empty, prompt)."""
        stripped = line.strip()
        if not stripped or "Default RD" in line or line.startswith("#"):
            return True
        if re.fullmatch(
            rf"(?:\S+[>#]\s*)?show ip vrf {VRF_ARGUMENT}", " ".join(line.split()), re.I
        ):
            return True
        return "#" in line and "show" in line

    @classmethod
    def _process_vrf_match(cls, match: re.Match[str]) -> VrfEntry:
        """Build a VrfEntry from a VRF pattern match."""
        default_rd = match.group("default_rd").strip()
        interface = match.group("interface")

        entry: VrfEntry = {
            "interfaces": [canonical_interface_name(interface, os=OS.CISCO_IOSXE)],
        }
        if default_rd != "<not set>":
            entry["default_rd"] = default_rd
        return entry

    @classmethod
    def parse(cls, output: str) -> ShowIpVrfResult:
        """Parse 'show ip vrf' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed VRF data keyed by VRF name.

        Raises:
            ValueError: If no VRFs found.
        """
        vrfs: dict[str, VrfEntry] = {}
        current_vrf: str | None = None

        for line in output.splitlines():
            if cls._is_skip_line(line):
                continue

            match = cls._VRF_PATTERN.match(line)
            if match:
                name = match.group("name")
                vrfs[name] = cls._process_vrf_match(match)
                current_vrf = name
                continue

            cont_match = cls._CONTINUATION_PATTERN.match(line)
            if cont_match and current_vrf:
                interface = cont_match.group("interface")
                vrfs[current_vrf]["interfaces"].append(
                    canonical_interface_name(interface, os=OS.CISCO_IOSXE)
                )

        if not vrfs:
            msg = "No VRFs found in output"
            raise ValueError(msg)

        return ShowIpVrfResult(vrfs=vrfs)
