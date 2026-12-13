"""Parser for 'show lldp neighbors' command on IOS."""

import re
from typing import ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios._lldp_common import normalize_remote_port
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name


class LldpNeighborEntry(TypedDict):
    """Schema for a single LLDP neighbor entry."""

    hold_time: int
    port_id: str
    capabilities: NotRequired[str]


class ShowLldpNeighborsResult(TypedDict):
    """Schema for 'show lldp neighbors' parsed output."""

    neighbors: dict[str, dict[str, LldpNeighborEntry]]
    total_entries: int


@register(OS.CISCO_IOS, "show lldp neighbors")
@register(OS.CISCO_IOSXE, "show lldp neighbors")
class ShowLldpNeighborsParser(BaseParser[ShowLldpNeighborsResult]):
    """Parser for 'show lldp neighbors' command.

    Parses LLDP neighbor information showing connected devices.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LLDP})

    # Pattern for neighbor entries - handles variable spacing
    # Device ID           Local Intf     Hold-time  Capability      Port ID
    # 10.10.191.112       Gi1/0/44       171        B,T             7038.eeff.50a4
    # Polycom VVX 500     Gi1/0/2        120        T               0004.f2d1.2222
    # Device ID can contain spaces, so use non-greedy match up to local interface
    # Capability codes are single uppercase letters separated by commas (R, B, T, etc.)
    _NEIGHBOR_PATTERN = re.compile(
        r"^(?P<device_id>.+?)\s+"
        rf"(?P<local_intf>{INTERFACE_NAME})\s+"
        r"(?P<hold_time>\d+)\s+"
        r"(?:(?P<capability>[A-Z,]+)\s+)?"
        r"(?P<port_id>\S+)$"
    )

    # Pattern for total entries line
    _TOTAL_PATTERN = re.compile(r"^Total entries displayed:\s*(?P<total>\d+)", re.I)

    _NOT_ENABLED_PATTERN = re.compile(r"^\s*% LLDP is not enabled\s*$", re.M)

    @classmethod
    def _match_neighbor(cls, line: str, column: int) -> re.Match[str] | None:
        """Split a full-width device ID before its last word can join the port."""
        if (
            len(line) > column
            and not line[column - 1].isspace()
            and not line[column].isspace()
        ):
            match = cls._NEIGHBOR_PATTERN.match(line[:column] + " " + line[column:])
            if match:
                return match
        return cls._NEIGHBOR_PATTERN.match(line)

    @classmethod
    def parse(cls, output: str) -> ShowLldpNeighborsResult:
        """Parse 'show lldp neighbors' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed LLDP neighbors keyed by local interface, then device_id.
            Empty when LLDP is off or the device lists no neighbors.

        Raises:
            ValueError: If no neighbors or total count found.
        """
        # A neighbor could use this message as its name, so rule out a table.
        if "Device ID" not in output and cls._NOT_ENABLED_PATTERN.search(output):
            return {"neighbors": {}, "total_entries": 0}

        neighbors: dict[str, dict[str, LldpNeighborEntry]] = {}
        total_entries: int | None = None

        header = re.search(r"^Device ID\s+(?=Local Intf)", output, re.MULTILINE)
        port_column = len(header[0]) if header else 20
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            # Check for total entries line
            total_match = cls._TOTAL_PATTERN.match(line)
            if total_match:
                total_entries = int(total_match.group("total"))
                continue

            match = cls._match_neighbor(line, port_column)
            if match:
                device_id = match.group("device_id")
                local_intf = canonical_interface_name(
                    match.group("local_intf"), os=OS.CISCO_IOS
                )
                hold_time = int(match.group("hold_time"))
                capability = match.group("capability")
                port_id = normalize_remote_port(match.group("port_id"))

                # Initialize interface dict if needed
                if local_intf not in neighbors:
                    neighbors[local_intf] = {}

                entry: LldpNeighborEntry = {
                    "hold_time": hold_time,
                    "port_id": port_id,
                }

                if capability:
                    entry["capabilities"] = capability

                neighbors[local_intf][device_id] = entry

        if not neighbors and total_entries != 0:
            msg = "No LLDP neighbors found in output"
            raise ValueError(msg)

        if total_entries is None:
            msg = "No total entries count found in output"
            raise ValueError(msg)

        return ShowLldpNeighborsResult(
            neighbors=neighbors,
            total_entries=total_entries,
        )
