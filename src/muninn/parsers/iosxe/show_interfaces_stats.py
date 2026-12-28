"""Parser for 'show interfaces stats' command on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, cli_lines, counter_value, sparse_row
from muninn.parsers.iosxe._switching_ports import SELECTED_PORT
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_stats import (
        ShowInterfacesStatsResultWithNulls,
        ShowInterfaceStatResultWithNulls,
    )

SwitchingPath = Annotated[
    str, SchemaDoc("Switching path name or `Total` for all paths.")
]

# Matches an interface line that introduces a new block, e.g.:
#   GigabitEthernet0/0
#   GigabitEthernet1/0/1
_INTERFACE_RE = re.compile(r"^(?P<interface>[A-Za-z][A-Za-z\-]*\d[\w/.:-]*)\s*$")

# Matches a disabled interface line, e.g.:
#   Interface Vlan1 is disabled
_DISABLED_RE = re.compile(r"^\s*Interface\s+(?P<interface>\S+)\s+is\s+disabled\s*$")

# Matches a switching-path data row with four counters, e.g.:
#                Processor  111620314 9269233375    1660962  350653952
_DATA_ROW_RE = re.compile(
    r"^\s+(?P<path>.+?)\s{2,}"
    r"(?P<pkts_in>\d+)\s+"
    r"(?P<chars_in>\d+)\s+"
    r"(?P<pkts_out>\d+)\s+"
    r"(?P<chars_out>\d+)\s*$"
)

# Matches the column header line (not data).
_HEADER_RE = re.compile(
    r"^\s+Switching\s+path\s+Pkts\s+In\s+Chars\s+In"
    r"\s+Pkts\s+Out\s+Chars\s+Out\s*$"
)


class SwitchingPathEntry(TypedDict):
    """Counters for a single switching path on an interface."""

    pkts_in: int
    chars_in: int
    pkts_out: int
    chars_out: int


class InterfaceStatsEntry(TypedDict):
    """Stats for a single interface.

    Each key in ``switching_paths`` is a normalized switching-path name
    (e.g. ``"Processor"``, ``"Route Cache"``, ``"Distributed Cache"``,
    ``"Total"``).
    """

    disabled: NotRequired[bool]
    switching_paths: NotRequired[dict[SwitchingPath, SwitchingPathEntry]]


class ShowInterfacesStatsResult(TypedDict):
    """Schema for 'show interfaces stats' parsed output."""

    interfaces: dict[InterfaceName, InterfaceStatsEntry]


def _normalize_path_name(raw: str) -> str:
    """Normalize a switching-path label to title case with single spaces."""
    return " ".join(raw.split()).title()


@register(
    OS.CISCO_IOSXE,
    rf"show interfaces? (?P<interface>{SELECTED_PORT}) stats",
    doc_template="show interfaces <interface> stats",
)
@register(OS.CISCO_IOSXE, "show interfaces stats")
class ShowInterfacesStatsParser(
    BaseParser[ShowInterfacesStatsResult, "ShowInterfacesStatsResultWithNulls"]
):
    """Parser for 'show interfaces stats' on IOS-XE.

    The command emits per-interface blocks showing packet and character
    counters broken down by switching path (Processor, Route cache,
    Distributed cache, Total). Disabled interfaces are noted with a
    single ``Interface <name> is disabled`` line.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesStatsResult:
        """Parse 'show interfaces stats' output.

        Args:
            output: Raw CLI output from the
                ``show interfaces stats`` command.

        Returns:
            Parsed interface stats keyed by canonical interface name.

        Raises:
            ValueError: If no interface data is found in the output.
        """
        interfaces: dict[str, InterfaceStatsEntry] = {}
        current_interface: str | None = None

        for raw_line in output.splitlines():
            line = raw_line.rstrip()

            # Check for disabled interface line.
            disabled_match = _DISABLED_RE.match(line)
            if disabled_match:
                iface = canonical_interface_name(
                    disabled_match.group("interface"), os=OS.CISCO_IOSXE
                )
                interfaces[iface] = {"disabled": True}
                current_interface = None
                continue

            # Check for a new interface block header.
            iface_match = _INTERFACE_RE.match(line)
            if iface_match:
                current_interface = canonical_interface_name(
                    iface_match.group("interface"), os=OS.CISCO_IOSXE
                )
                interfaces.setdefault(current_interface, {})
                continue

            # Skip the column-header line.
            if _HEADER_RE.match(line):
                continue

            # Try to parse a switching-path data row.
            if current_interface is None:
                continue
            data_match = _DATA_ROW_RE.match(line)
            if data_match:
                path_name = _normalize_path_name(data_match.group("path"))
                entry: SwitchingPathEntry = {
                    "pkts_in": int(data_match.group("pkts_in")),
                    "chars_in": int(data_match.group("chars_in")),
                    "pkts_out": int(data_match.group("pkts_out")),
                    "chars_out": int(data_match.group("chars_out")),
                }
                iface_data = interfaces[current_interface]
                paths = iface_data.setdefault("switching_paths", {})
                paths[path_name] = entry

        if not interfaces:
            msg = "No interfaces found in 'show interfaces stats' output"
            raise ValueError(msg)

        return {"interfaces": interfaces}


class PathCounters(TypedDict, total=False):
    """Reported packet and character counts for a switching path."""

    pkts_in: int
    chars_in: int
    pkts_out: int
    chars_out: int


class InterfaceStat(TypedDict, total=False):
    """Disabled state or switching paths for the requested interface."""

    disabled: bool
    switching_paths: dict[SwitchingPath, PathCounters]


class ShowInterfaceStatResult(TypedDict):
    """Switching statistics for a selected interface."""

    interfaces: dict[InterfaceName, InterfaceStat]


def _path_counters(line: str, gaps: tuple[int, ...]) -> tuple[str, PathCounters]:
    """Locate omitted fields using the right edges of the switching path headings."""
    if not (label := re.match(r"\s*(\S+(?: \S+)*?)(?=\s{2,}|\s+\d)", line)):
        raise ValueError(f"Invalid switching path row: {line}")
    path = _normalize_path_name(label[1])
    values = re.findall(CELL, line[label.end() :])
    if len(values) < 4:
        row = sparse_row(line, gaps)
        values = re.findall(CELL, row.strip()[len(label[1]) :])
    if len(values) != 4:
        raise ValueError(f"Invalid switching path row: {line}")
    keys = ("pkts_in", "chars_in", "pkts_out", "chars_out")
    fields = {
        key: count
        for key, value in zip(keys, values, strict=True)
        if (count := counter_value(value, line)) is not None
    }
    return path, cast(PathCounters, fields)


@register(
    OS.CISCO_IOSXE,
    rf"show interfaces (?P<interface>{INTERFACE_ARGUMENT}) stat",
    doc_template="show interfaces <interface> stat",
)
class ShowInterfaceStatParser(
    BaseParser[ShowInterfaceStatResult, "ShowInterfaceStatResultWithNulls"]
):
    """Validate the one-interface form, retaining the stats field names."""

    tags = ShowInterfacesStatsParser.tags

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceStatResult:
        """Use the printed heading to locate any omitted counts."""
        lines = cli_lines(output, aligned=True)
        if lines and (disabled := _DISABLED_RE.fullmatch(lines[0])):
            if len(lines) != 1:
                raise ValueError(f"Unexpected statistics: {lines[1]}")
            name = canonical_interface_name(disabled[1], os=OS.CISCO_IOSXE)
            return {"interfaces": {name: {"disabled": True}}}
        if not lines or not (interface := _INTERFACE_RE.fullmatch(lines[0].strip())):
            raise ValueError(f"Expected interface: {lines[:1]}")
        if len(lines) < 2 or not _HEADER_RE.fullmatch(lines[1]):
            raise ValueError(f"Expected switching path heading: {lines[1:2]}")
        name = canonical_interface_name(interface[1], os=OS.CISCO_IOSXE)
        gaps = tuple(
            m.end()
            for m in re.finditer(r"path|(?:Pkts|Chars)\s+In|Pkts\s+Out", lines[1])
        )
        paths: dict[str, PathCounters] = {}
        for line in lines[2:]:
            path, fields = _path_counters(line, gaps)
            add(paths, path, fields, line)
        if not paths:
            raise ValueError("Missing interface statistics")
        return {"interfaces": {name: {"switching_paths": paths}}}
