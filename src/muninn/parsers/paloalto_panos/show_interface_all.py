"""Parser for 'show interface all' on PAN-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated, unwrap_names
from muninn.patterns import (
    INTERFACE_NAME_RE,
    IPV4_PREFIX_RE,
    MAC_ADDRESS_COLON,
    SEPARATOR_DASH_SPACE_RE,
)
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.paloalto_panos.show_interface_all import (
        ShowInterfaceAllResultWithNulls,
    )


class HardwareEntry(TypedDict):
    """Physical link properties and MAC address."""

    id: int
    speed: NotRequired[str]
    duplex: NotRequired[str]
    state: str
    fec: NotRequired[str]
    mac_address: NotRequired[str]


class LogicalEntry(TypedDict):
    """Logical forwarding configuration with all printed addresses."""

    id: int
    vsys: int
    zone: NotRequired[str]
    forwarding: NotRequired[str]
    tag: NotRequired[int]
    addresses: NotRequired[list[str]]


class ShowInterfaceAllResult(TypedDict):
    """The three interface tables with their reported totals."""

    total_configured_hardware_interfaces: int
    hardware_interfaces: dict[InterfaceName, HardwareEntry]
    total_aggregation_groups: NotRequired[int]
    aggregation_groups: NotRequired[dict[InterfaceName, list[str]]]
    total_configured_logical_interfaces: int
    logical_interfaces: dict[InterfaceName, LogicalEntry]


_LINK = r"(\[n/a\]|[^/\s]+)"
_HARDWARE = re.compile(
    rf"(\S+)\s+(\d+)\s+{_LINK}/{_LINK}/{_LINK}/{_LINK}(?:\s+({MAC_ADDRESS_COLON}|-+|N/A))?"
)
_LOGICAL = re.compile(
    r"(\S+)\s+(\d+)\s+(\d+)\s+(?:(.+?)\s+)?(\d+|-+|N/A)(?:\s+(?!\d+$)(\S+))?"
)
_EMPTY = {"[n/a]", "ukn"}
_TOTAL = re.compile(
    r"(total configured hardware interfaces|aggregation groups|"
    r"total configured logical interfaces):\s+(\d+)"
)


def _hardware(lines: list[str]) -> dict[str, HardwareEntry]:
    interfaces: dict[str, HardwareEntry] = {}
    for raw in unwrap_names(lines):
        line = raw.strip()
        if " ".join(line.split()) == "name id speed/duplex/state/fec mac address":
            continue
        if not (row := _HARDWARE.fullmatch(line)):
            raise ValueError(f"Invalid hardware interface: {line}")
        name = canonical_interface_name(row[1], os=OS.PALOALTO_PANOS)
        if name in interfaces:
            raise ValueError(f"Duplicate hardware interface: {line}")
        entry = HardwareEntry(id=int(row[2]), state=row[5])
        if populated(row[7]):
            entry["mac_address"] = row[7]
        if populated(row[3]) and row[3].lower() not in _EMPTY:
            entry["speed"] = row[3]
        if populated(row[4]) and row[4].lower() not in _EMPTY:
            entry["duplex"] = row[4]
        if populated(row[6]) and row[6].lower() not in _EMPTY:
            entry["fec"] = row[6]
        interfaces[name] = entry
    return interfaces


def _groups(lines: list[str]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    members = None
    for raw in lines:
        line = raw.strip()
        if match := re.fullmatch(r"(\S+) members:", line):
            name = canonical_interface_name(match[1], os=OS.PALOALTO_PANOS)
            if name in groups:
                raise ValueError(f"Duplicate group: {line}")
            members = groups[name] = []
            continue
        for token in line.split():
            name = canonical_interface_name(token, os=OS.PALOALTO_PANOS)
            if (
                members is None
                or not INTERFACE_NAME_RE.fullmatch(token)
                or name in members
            ):
                raise ValueError(f"Invalid or duplicate member: {line}")
            members.append(name)
    return groups


def _logical(lines: list[str]) -> dict[str, LogicalEntry]:
    interfaces: dict[str, LogicalEntry] = {}
    entry = None
    forwarding = None
    for raw in unwrap_names(lines):
        line = raw.strip()
        if " ".join(line.split()) == "name id vsys zone forwarding tag address":
            forwarding = line.index("forwarding")
            continue
        if entry is not None and IPV4_PREFIX_RE.fullmatch(line):
            if line in entry.get("addresses", []):
                raise ValueError(f"Duplicate address: {line}")
            entry.setdefault("addresses", []).append(line)
            continue
        if forwarding is None or not (row := _LOGICAL.fullmatch(line)):
            raise ValueError(f"Invalid logical interface: {line}")
        name = canonical_interface_name(row[1], os=OS.PALOALTO_PANOS)
        if name in interfaces:
            raise ValueError(f"Duplicate logical interface: {line}")
        entry = _logical_entry(row, forwarding)
        interfaces[name] = entry
    return interfaces


def _logical_entry(row: re.Match[str], forwarding: int) -> LogicalEntry:
    entry = LogicalEntry(id=int(row[2]), vsys=int(row[3]))
    middle = row[4] or ""
    # Both zone and forwarding may be empty. Split at the heading only
    # when the column boundary is whitespace, so long zones stay intact.
    boundary = forwarding - row.start(4)
    if boundary <= 0:
        zone, context = "", middle
    elif boundary >= len(middle):
        zone, context = middle, ""
    elif middle[boundary - 1].isspace():
        zone, context = middle[:boundary].strip(), middle[boundary:]
    else:
        parts = middle.rsplit(maxsplit=1)
        zone, context = (parts[0], parts[1]) if len(parts) == 2 else (middle, "")
    if populated(zone):
        entry["zone"] = zone
    if populated(context):
        entry["forwarding"] = context
    if populated(row[5]):
        entry["tag"] = int(row[5])
    if populated(row[6]):
        entry["addresses"] = [row[6]]
    return entry


@register(OS.PALOALTO_PANOS, "show interface all")
class ShowInterfaceAllParser(
    BaseParser[ShowInterfaceAllResult, "ShowInterfaceAllResultWithNulls"]
):
    """Parse PAN-OS hardware, aggregation, and logical interface information."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceAllResult:
        """Separate the tables at their printed totals."""
        sections: dict[str, tuple[int, list[str]]] = {}
        rows = None
        for raw in cli_lines(output, cls.command):
            line = raw.strip()
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if match := _TOTAL.fullmatch(line):
                if match[1] in sections:
                    raise ValueError(f"Duplicate interface table: {line}")
                rows = []
                sections[match[1]] = (int(match[2]), rows)
            elif rows is None:
                raise ValueError(f"Missing interface table before: {line}")
            else:
                rows.append(raw)
        if (
            "total configured hardware interfaces" not in sections
            or "total configured logical interfaces" not in sections
        ):
            raise ValueError("Incomplete interface tables")
        hw, hardware = sections["total configured hardware interfaces"]
        logical_count, logical = sections["total configured logical interfaces"]
        result = ShowInterfaceAllResult(
            total_configured_hardware_interfaces=hw,
            hardware_interfaces=_hardware(hardware),
            total_configured_logical_interfaces=logical_count,
            logical_interfaces=_logical(logical),
        )
        if "aggregation groups" in sections:
            count, groups = sections["aggregation groups"]
            result["total_aggregation_groups"] = count
            result["aggregation_groups"] = _groups(groups)
        return result
