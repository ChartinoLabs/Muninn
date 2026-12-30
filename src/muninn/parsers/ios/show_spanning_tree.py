"""Parser for 'show spanning-tree' command on IOS/IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._command_output import command_body
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_spanning_tree import (
        ShowSpanningTreeInterfaceResultWithNulls,
        ShowSpanningTreeResultWithNulls,
    )

# --- Role and status normalization maps ---
_ROLE_MAP: dict[str, str] = {
    "root": "root",
    "desg": "designated",
    "altn": "alternate",
    "mstr": "master",
    "back": "backup",
}

_STATUS_MAP: dict[str, str] = {
    "fwd": "forwarding",
    "blk": "blocking",
    "lrn": "learning",
    "lis": "listening",
}


InstanceName = Annotated[
    str, SchemaDoc("Spanning tree instance name including the VLAN or MST prefix.")
]


class InterfaceEntry(TypedDict):
    """Schema for a single STP interface entry."""

    name: str
    role: str
    status: str
    cost: NotRequired[int]
    priority: NotRequired[int]
    port_number: NotRequired[int]
    type: NotRequired[str]


class RootIdEntry(TypedDict):
    """Schema for the Root ID section."""

    priority: NotRequired[int]
    address: NotRequired[str]
    hello_time: NotRequired[int]
    max_age: NotRequired[int]
    forward_delay: NotRequired[int]
    cost: NotRequired[int]
    port_number: NotRequired[int]
    port_name: NotRequired[str]


class BridgeIdEntry(TypedDict):
    """Schema for the Bridge ID section."""

    priority: NotRequired[int]
    priority_base: NotRequired[int]
    sys_id_ext: NotRequired[int]
    address: NotRequired[str]
    hello_time: NotRequired[int]
    max_age: NotRequired[int]
    forward_delay: NotRequired[int]
    is_root: NotRequired[bool]
    aging_time: NotRequired[int]


class InstanceEntry(TypedDict):
    """Schema for a single STP instance (VLAN or MST)."""

    name: str
    protocol: NotRequired[str]
    root_id: NotRequired[RootIdEntry]
    bridge_id: NotRequired[BridgeIdEntry]
    interfaces: NotRequired[dict[InterfaceName, InterfaceEntry]]


class ShowSpanningTreeResult(TypedDict):
    """Schema for 'show spanning-tree' parsed output."""

    instances: dict[InstanceName, InstanceEntry]


# --- Regex patterns ---
_INSTANCE_RE = re.compile(r"^(VLAN\d+|MST\d+)\s*$")
_PROTOCOL_RE = re.compile(r"^\s*Spanning tree enabled protocol (\S+)\s*$")
_PRIORITY_RE = re.compile(r"^\s*Priority\s+(\d+)\s*$")
_PRIORITY_EXT_RE = re.compile(
    r"^\s*Priority\s+(\d+)\s+\(priority\s+(\d+)\s+sys-id-ext\s+(\d+)\)\s*$"
)
_ADDRESS_RE = re.compile(r"^\s*Address\s+([0-9a-f.]+)\s*$")
_COST_RE = re.compile(r"^\s*Cost\s+(\d+)\s*$")
_PORT_RE = re.compile(r"^\s*Port\s+(\d+)\s+\((\S+)\)\s*$")
_TIMERS_RE = re.compile(
    r"^\s*Hello Time\s+(\d+)\s+sec\s+Max Age\s+(\d+)\s+sec"
    r"\s+Forward Delay\s+(\d+)\s+sec\s*$"
)
_AGING_RE = re.compile(r"^\s*Aging Time\s+(\d+)\s+sec\s*$")
_IS_ROOT_RE = re.compile(r"^\s*This bridge is the root\s*$")
_INTF_RE = re.compile(
    r"^(\S+)\s+(Root|Desg|Altn|Mstr|Back)\s+"
    r"(FWD|BLK|LRN|LIS|BKN\*?)\s*"  # a broken port has no space: BKN*100
    r"(\d+)\s+(\d+)\.(\d+)\s+(.+?)\s*$"
)
_INSTANCE_ROW = re.compile(
    r"^(G\d+:VLAN\d+)\s+(\S+)\s+"
    rf"(\S+?)\s*({NUMBER})\s+({NUMBER})\.({NUMBER})(?:\s+(.+?))?\s*$"
)
_INSTANCE_HEADER = re.compile(
    r"(?:Vlan|Mst Instance)\s+Role\s+Sts\s+Cost\s+Prio\.Nbr\s+Type"
)
_SEPARATOR_RE = re.compile(r"^-{4,}")
_HEADER_RE = re.compile(r"^Interface\s+Role\s+Sts\s+Cost")


def _split_instances(output: str) -> list[tuple[str, list[str]]]:
    """Split output into per-instance blocks keyed by instance name."""
    blocks: list[tuple[str, list[str]]] = []
    current_name: str | None = None
    current_lines: list[str] = []

    for line in output.splitlines():
        m = _INSTANCE_RE.match(line)
        if m:
            if current_name is not None:
                blocks.append((current_name, current_lines))
            current_name = m.group(1)
            current_lines = []
        elif current_name is not None:
            current_lines.append(line)

    if current_name is not None:
        blocks.append((current_name, current_lines))

    return blocks


def _parse_root_id(lines: list[str]) -> tuple[RootIdEntry | None, bool | None]:
    """Parse Root ID section lines. Returns (root_id, is_root)."""
    root: dict = {}
    is_root = None

    for line in lines:
        m = _PRIORITY_RE.match(line)
        if m:
            root["priority"] = int(m.group(1))
            continue

        m = _ADDRESS_RE.match(line)
        if m:
            root["address"] = m.group(1)
            continue

        m = _COST_RE.match(line)
        if m:
            root["cost"] = int(m.group(1))
            continue

        m = _PORT_RE.match(line)
        if m:
            # A root port identifies a path to another bridge.
            if is_root is None:
                is_root = False
            root["port_number"] = int(m.group(1))
            root["port_name"] = canonical_interface_name(m.group(2), os=OS.CISCO_IOS)
            continue

        m = _TIMERS_RE.match(line)
        if m:
            root["hello_time"] = int(m.group(1))
            root["max_age"] = int(m.group(2))
            root["forward_delay"] = int(m.group(3))
            continue

        if _IS_ROOT_RE.match(line):
            is_root = True

    return (cast(RootIdEntry, root) if root else None), is_root


def _parse_bridge_id(lines: list[str], is_root: bool | None) -> BridgeIdEntry | None:
    """Parse Bridge ID section lines."""
    bridge: dict = {}
    if is_root is not None:
        bridge["is_root"] = is_root

    for line in lines:
        m = _PRIORITY_EXT_RE.match(line)
        if m:
            bridge["priority"] = int(m.group(1))
            bridge["priority_base"] = int(m.group(2))
            bridge["sys_id_ext"] = int(m.group(3))
            continue

        m = _ADDRESS_RE.match(line)
        if m:
            bridge["address"] = m.group(1)
            continue

        m = _TIMERS_RE.match(line)
        if m:
            bridge["hello_time"] = int(m.group(1))
            bridge["max_age"] = int(m.group(2))
            bridge["forward_delay"] = int(m.group(3))
            continue

        m = _AGING_RE.match(line)
        if m:
            bridge["aging_time"] = int(m.group(1))

    return cast(BridgeIdEntry, bridge) if bridge else None


def parse_instance_table(output: str) -> dict[str, InterfaceEntry]:
    """Keep the released VLAN and MST table tolerant of extra detail."""
    instances = parse_interfaces(output.splitlines(), by_instance=True)
    if instances:
        return instances
    body = command_body(output, r"show spanning-tree interface \S+")
    for line in body.splitlines():
        row = line.strip()
        if (
            not row
            or _INSTANCE_HEADER.fullmatch(row)
            or SEPARATOR_DASH_SPACE_RE.fullmatch(row)
        ):
            continue
        if not (match := _INSTANCE_ROW.fullmatch(row)):
            raise ValueError(f"Invalid spanning-tree instance row: {line}")
        name = match[1]
        if name in instances:
            raise ValueError(f"Duplicate spanning-tree instance: {line}")
        instances[name] = _interface_entry(name, match)
    return instances


def _interface_entry(name: str, match: re.Match[str]) -> InterfaceEntry:
    role, status = match[2], match[3]
    entry = InterfaceEntry(
        name=name,
        role=_ROLE_MAP.get(role.lower(), role),
        status="broken"
        if status in {"BKN", "BKN*"}
        else _STATUS_MAP.get(status.lower(), status),
    )
    if match[4].isdecimal():
        entry["cost"] = int(match[4])
    if match[5].isdecimal():
        entry["priority"] = int(match[5])
    if match[6].isdecimal():
        entry["port_number"] = int(match[6])
    if match[7] and (match.re is _INTF_RE or not is_unset(match[7])):
        entry["type"] = match[7]
    return entry


def parse_interfaces(
    lines: list[str], *, by_instance: bool = False
) -> dict[str, InterfaceEntry]:
    """Parse the interface table section."""
    interfaces: dict[str, InterfaceEntry] = {}

    for line in lines:
        m = _INTF_RE.match(line)
        if not m:
            continue

        raw_name = m.group(1)
        if by_instance:
            if not _INSTANCE_RE.fullmatch(raw_name):
                continue
            name = raw_name
        else:
            name = canonical_interface_name(raw_name, os=OS.CISCO_IOS)
        interfaces[name] = _interface_entry(name, m)

    return interfaces


def _extract_section_lines(lines: list[str], start_marker: str) -> list[str]:
    """Extract lines belonging to a named section (Root ID or Bridge ID)."""
    section_lines: list[str] = []
    in_section = False

    for line in lines:
        stripped = line.strip()
        if stripped.startswith(start_marker):
            in_section = True
            # The first line may have content after the marker
            remainder = stripped[len(start_marker) :].strip()
            if remainder:
                section_lines.append("  " + remainder)
            continue

        if in_section:
            # Section ends at empty line or new section header
            is_end = (
                not stripped
                or stripped.startswith("Bridge ID")
                or _HEADER_RE.match(line)
            )
            if is_end:
                break
            section_lines.append(line)

    return section_lines


def _parse_instance(name: str, lines: list[str]) -> InstanceEntry:
    """Parse a single STP instance block."""
    entry: InstanceEntry = {"name": name}
    for line in lines:
        m = _PROTOCOL_RE.match(line)
        if m:
            entry["protocol"] = m.group(1)
            break

    root_lines = _extract_section_lines(lines, "Root ID")
    bridge_lines = _extract_section_lines(lines, "Bridge ID")

    root_id, is_root = _parse_root_id(root_lines)
    bridge_id = _parse_bridge_id(bridge_lines, is_root)

    # Extract interface lines (after header/separator)
    intf_lines: list[str] = []
    past_header = False
    for line in lines:
        if past_header:
            intf_lines.append(line)
        elif _SEPARATOR_RE.match(line.strip()):
            past_header = True

    if root_id is not None:
        entry["root_id"] = root_id
    if bridge_id is not None:
        entry["bridge_id"] = bridge_id
    if past_header or any(_HEADER_RE.match(line) for line in lines):
        entry["interfaces"] = parse_interfaces(intf_lines)
    return entry


@register(OS.CISCO_IOS, r"show spanning-tree vlan (?P<vlan>\d+)")
@register(OS.CISCO_IOS, "show spanning-tree")
@register(OS.CISCO_IOSXE, "show spanning-tree")
@register(OS.CISCO_IOSXE, r"show spanning-tree vlan (?P<vlan>\d+)")
class ShowSpanningTreeParser(
    BaseParser[ShowSpanningTreeResult, "ShowSpanningTreeResultWithNulls"]
):
    """Parser for 'show spanning-tree' on IOS/IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {
            ParserTag.STP,
            ParserTag.SWITCHING,
        }
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeResult:
        """Parse 'show spanning-tree' output."""
        blocks = _split_instances(output)
        instances: dict[str, InstanceEntry] = {}

        for name, block_lines in blocks:
            instances[name] = _parse_instance(name, block_lines)

        return {"instances": instances}


class ShowSpanningTreeInterfaceResult(TypedDict):
    """One row per VLAN or MST instance on the requested port."""

    instances: dict[InstanceName, InterfaceEntry]


@register(OS.CISCO_IOS, r"show spanning-tree interface (?P<interface>\S+)")
class ShowSpanningTreeInterfaceParser(
    BaseParser[
        ShowSpanningTreeInterfaceResult, "ShowSpanningTreeInterfaceResultWithNulls"
    ]
):
    """Parse the instance table of a single IOS spanning tree port."""

    tags: ClassVar[frozenset[ParserTag]] = ShowSpanningTreeParser.tags

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeInterfaceResult:
        """Keep the printed instance name, including its VLAN or MST prefix."""
        instances = parse_instance_table(output)
        if not instances:
            msg = "No spanning tree instances found"
            raise ValueError(msg)
        return {"instances": instances}
