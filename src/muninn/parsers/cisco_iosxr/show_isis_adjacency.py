"""Parser for 'show isis adjacency' command on Cisco IOS-XR."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import LocalInterface, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_adjacency import (
        ShowIsisAdjacencyResultWithNulls,
    )

InstanceId = Annotated[str, SchemaDoc("IS-IS instance name or number.")]
Level = Annotated[str, SchemaDoc("IS-IS level number, such as `1` or `2`.")]
SystemId = Annotated[str, SchemaDoc("Neighbor's IS-IS system ID or hostname.")]


class IsisAdjacencyEntry(TypedDict):
    """Schema for a single IS-IS adjacency entry.

    Attributes:
        snpa: Subnetwork Point of Attachment (e.g., ``*PtoP*`` or a MAC address).
        state: Adjacency state (e.g., ``Up``, ``Down``, ``Init``).
        hold_time: Hold timer countdown in seconds.
        uptime: Time since adjacency formed (e.g., ``5w0d``, ``3d12h``).
            Omitted while the adjacency is not up.
        nsf: Non-stop forwarding capability (``Yes`` or ``No``).
        ipv4_bfd: IPv4 BFD session state. Omitted when not configured.
        ipv6_bfd: IPv6 BFD session state. Omitted when not configured.
    """

    snpa: str
    state: str
    hold_time: int
    uptime: NotRequired[str]
    nsf: NotRequired[str]
    ipv4_bfd: NotRequired[str]
    ipv6_bfd: NotRequired[str]
    bfd_status: NotRequired[str]
    adjacency_flaps: NotRequired[int]
    area_addresses: NotRequired[list[str]]
    ipv4_addresses: NotRequired[list[str]]
    primary_ipv4: NotRequired[str]
    primary_ipv6: NotRequired[str]
    ipv6_addresses: NotRequired[list[str]]
    topologies: NotRequired[list[str]]


class ShowIsisAdjacencyResult(TypedDict):
    """Schema for 'show isis adjacency' parsed output.

    Top-level keys are IS-IS instance IDs. Each instance maps levels to
    adjacency tables keyed by system ID and canonical interface name.
    Adjacency counts are keyed by instance and level.
    """

    instances: dict[
        InstanceId,
        dict[Level, dict[SystemId, dict[LocalInterface, IsisAdjacencyEntry]]],
    ]
    total_adjacency_count: NotRequired[dict[InstanceId, dict[Level, int]]]


# Instance/level header: "IS-IS <tag> Level-<n> adjacencies:"
_INSTANCE_PATTERN = re.compile(
    r"^IS-IS\s+(?P<instance>\S+)\s+Level-(?P<level>\d+)\s+adjacencies:\s*$"
)

# Summary footer: "Total adjacency count: N"
_TOTAL_PATTERN = re.compile(r"^Total\s+adjacency\s+count:\s+(?P<count>\d+)\s*$")

# Adjacency line. Handles three layout variants depending on terminal width:
# 1. Single-line (wide): system_id iface snpa state hold uptime nsf ipv4_bfd ipv6_bfd
# 2. Two-line (NSF on line 1): line1 ends after nsf; BFD on line 2
# 3. Two-line (NSF wraps): line1 ends after uptime; nsf + BFD on line 2
_ADJACENCY_LINE1 = re.compile(
    r"^(?P<system_id>\S+)\s+"
    r"(?P<interface>\S+)\s+"
    r"(?P<snpa>\S+)\s+"
    r"(?P<state>\w+)\s+"
    r"(?P<hold_time>\d+)\s+"
    r"(?P<uptime>not up|\S+)"
    r"(?:\s+(?P<nsf>Yes|No)"
    r"(?:\s+(?P<ipv4_bfd>\S+)\s+(?P<ipv6_bfd>\S+))?"
    r")?\s*$"
)


class _IsisAdjacencyTable:
    """Parser for 'show isis adjacency' command on IOS-XR.

    Parses IS-IS adjacency information. Adjacencies are grouped by IS-IS
    instance and level, then keyed by system ID and canonical interface name.

    The IOS-XR output wraps each adjacency across two lines due to terminal
    width constraints. The parser reassembles the two-line entries.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.ISIS,
            ParserTag.ROUTING,
        }
    )

    @classmethod
    def _parse(cls, output: str) -> "ShowIsisAdjacencyResult":
        """Parse 'show isis adjacency' output.

        Args:
            output: Raw CLI output from command.

        Returns:
            Parsed adjacency data grouped by IS-IS instance and level,
            then keyed by system ID and interface.

        Raises:
            ValueError: If no adjacencies found in output.
        """
        instances: dict[str, dict[str, dict[str, dict[str, IsisAdjacencyEntry]]]] = {}
        current_instance: str | None = None
        current_level: str | None = None
        totals: dict[str, dict[str, int]] = {}
        pending: dict | None = None

        for line in output.splitlines():
            stripped = line.strip()
            if not stripped:
                continue

            instance_match = _INSTANCE_PATTERN.match(stripped)
            if instance_match:
                pending = cls._flush(instances, pending)
                current_instance = instance_match.group("instance")
                current_level = instance_match.group("level")
                instances.setdefault(current_instance, {}).setdefault(current_level, {})
                continue

            total_match = _TOTAL_PATTERN.match(stripped)
            if total_match:
                pending = cls._flush(instances, pending)
                if current_instance is not None and current_level is not None:
                    totals.setdefault(current_instance, {})[current_level] = int(
                        total_match.group("count")
                    )
                continue

            adj_match = _ADJACENCY_LINE1.match(stripped)
            if adj_match:
                pending = cls._flush(instances, pending)
                pending = cls._build_pending(adj_match, current_instance, current_level)
                continue

            # Continuation line (second line of a two-line entry)
            if pending is not None:
                cls._apply_continuation(pending, stripped)

        cls._flush(instances, pending)

        if not instances:
            msg = "No IS-IS adjacencies found in output"
            raise ValueError(msg)

        result: ShowIsisAdjacencyResult = {"instances": instances}
        if totals:
            result["total_adjacency_count"] = totals
        return result

    @staticmethod
    def _detail(pending: dict, line: str) -> None:
        """Keep detail lines with their adjacency until the next row or footer."""
        label, _, raw = line.partition(":")
        value = raw.strip()
        fields = {
            "Area Address": "area_addresses",
            "Neighbor IPv4 Address": "ipv4_addresses",
            "Neighbor IPv6 Address": "ipv6_addresses",
            "Topology": "topologies",
        }
        if field := fields.get(label):
            pending.setdefault(field, []).append(value.rstrip("*"))
        elif label == "BFD Status":
            pending["bfd_status"] = value
        elif label == "Adjacency Flaps":
            pending["adjacency_flaps"] = int(value)

    @classmethod
    def _flush(
        cls,
        instances: dict[str, dict[str, dict[str, dict[str, IsisAdjacencyEntry]]]],
        pending: dict | None,
    ) -> None:
        """Commit a pending entry and return None to reset the state."""
        if pending is not None:
            cls._commit_entry(instances, pending)
        return None

    @staticmethod
    def _build_pending(
        match: re.Match[str],
        instance: str | None,
        level: str | None,
    ) -> dict:
        """Build a pending entry dict from a line-1 regex match."""
        return {
            "instance": instance,
            "level": level,
            "system_id": match.group("system_id"),
            "interface": match.group("interface"),
            "snpa": match.group("snpa"),
            "state": match.group("state"),
            "hold_time": int(match.group("hold_time")),
            "uptime": match.group("uptime"),
            "nsf": match.group("nsf"),
            "ipv4_bfd": match.group("ipv4_bfd"),
            "ipv6_bfd": match.group("ipv6_bfd"),
        }

    @classmethod
    def _apply_continuation(cls, pending: dict, stripped: str) -> None:
        """Parse the continuation line and apply BFD/NSF values to pending."""
        if ":" in stripped:
            cls._detail(pending, stripped)
            return
        tokens = stripped.split()
        if len(tokens) == 3 and tokens[0] in ("Yes", "No"):
            # NSF wrapped to line 2: nsf ipv4_bfd ipv6_bfd
            pending["nsf"] = tokens[0]
            pending["ipv4_bfd"] = tokens[1]
            pending["ipv6_bfd"] = tokens[2]
        elif len(tokens) == 2:
            # BFD only (NSF was on line 1): ipv4_bfd ipv6_bfd
            pending["ipv4_bfd"] = tokens[0]
            pending["ipv6_bfd"] = tokens[1]

    @staticmethod
    def _commit_entry(
        instances: dict[str, dict[str, dict[str, dict[str, IsisAdjacencyEntry]]]],
        pending: dict,
    ) -> None:
        """Commit a fully assembled adjacency entry into the result dict."""
        instance_id = pending["instance"]
        level = pending["level"]
        if instance_id is None or level is None:
            return

        system_id = pending["system_id"]
        interface_raw = pending["interface"].strip()
        interface = canonical_interface_name(interface_raw, os=OS.CISCO_IOSXR)

        level_table = instances.setdefault(instance_id, {}).setdefault(level, {})
        if system_id not in level_table:
            level_table[system_id] = {}

        entry: IsisAdjacencyEntry = {
            "snpa": pending["snpa"],
            "state": pending["state"],
            "hold_time": pending["hold_time"],
        }
        if pending["nsf"] is not None:
            entry["nsf"] = pending["nsf"]
        if pending["uptime"] != "not up":
            entry["uptime"] = pending["uptime"]

        # Only include BFD fields when they have a meaningful value
        ipv4_bfd = pending.get("ipv4_bfd")
        if ipv4_bfd is not None and ipv4_bfd.lower() != "none":
            entry["ipv4_bfd"] = ipv4_bfd

        ipv6_bfd = pending.get("ipv6_bfd")
        if ipv6_bfd is not None and ipv6_bfd.lower() != "none":
            entry["ipv6_bfd"] = ipv6_bfd

        _add_details(entry, pending)
        if interface in level_table[system_id]:
            msg = f"Duplicate adjacency for {system_id} on {interface}"
            raise ValueError(msg)
        level_table[system_id][interface] = entry


def _add_details(entry: IsisAdjacencyEntry, pending: dict) -> None:
    """Copy optional detail fields without inventing missing values."""
    if "bfd_status" in pending:
        entry["bfd_status"] = pending["bfd_status"]
    if "adjacency_flaps" in pending:
        entry["adjacency_flaps"] = pending["adjacency_flaps"]
    if "primary_ipv4" in pending:
        entry["primary_ipv4"] = pending["primary_ipv4"]
    if "primary_ipv6" in pending:
        entry["primary_ipv6"] = pending["primary_ipv6"]
    if "area_addresses" in pending:
        entry["area_addresses"] = pending["area_addresses"]
    if "ipv4_addresses" in pending:
        entry["ipv4_addresses"] = pending["ipv4_addresses"]
    if "ipv6_addresses" in pending:
        entry["ipv6_addresses"] = pending["ipv6_addresses"]
    if "topologies" in pending:
        entry["topologies"] = pending["topologies"]


@register(OS.CISCO_IOSXR, r"show isis instance (?P<instance>\S+) adjacency detail")
@register(
    OS.CISCO_IOSXR,
    r"show isis adjacency "
    r"(?P<neighbor>(?!Bundle-Ether\d+ |Loopback\d+ |\d+ )[^/ ]+) detail",
    doc_template="show isis adjacency <neighbor> detail",
)
@register(OS.CISCO_IOSXR, "show isis adjacency detail")
@register(OS.CISCO_IOSXR, "show isis adjacency")
class ShowIsisAdjacencyParser(
    _IsisAdjacencyTable,
    BaseParser[ShowIsisAdjacencyResult, "ShowIsisAdjacencyResultWithNulls"],
):
    """Parse the full table."""

    @classmethod
    def parse(cls, output: str) -> ShowIsisAdjacencyResult:
        """Read all displayed entries."""
        return cls._parse(output)


@register(
    OS.CISCO_IOSXR,
    r"show isis adjacency "
    r"(?P<interface>\S+/\S+|Bundle-Ether\d+|Loopback\d+|\d+) detail",
)
class ShowIsisAdjacencyInterfaceDetailParser(
    _IsisAdjacencyTable,
    BaseParser[ShowIsisAdjacencyResult, "ShowIsisAdjacencyResultWithNulls"],
):
    """Preserve the starred addresses on the selected link."""

    @staticmethod
    def _detail(pending: dict, line: str) -> None:
        _IsisAdjacencyTable._detail(pending, line)
        if m := re.fullmatch(r"Neighbor IPv([46]) Address:\s+(\S+)\*", line):
            field = f"primary_ipv{m[1]}"
            if pending.setdefault(field, m[2]) != m[2]:
                raise ValueError("Conflicting starred IS-IS addresses")

    @classmethod
    def parse(cls, output: str) -> ShowIsisAdjacencyResult:
        """Read the filtered output including additional detail fields."""
        return cls._parse(output)
