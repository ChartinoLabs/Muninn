"""Parse IOS-XE show idb output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_idb import ShowIdbResultWithNulls

IdbKind = Annotated[str, SchemaDoc("IDB summary column, such as HWIDBs.")]
IdbType = Annotated[str, SchemaDoc("IDB type code from the Type column.")]
Subblock = Annotated[str, SchemaDoc("Subblock name.")]


class Capacity(TypedDict, total=False):
    """Software IDB limit and usage."""

    maximum: int
    in_use: int


class Summary(TypedDict, total=False):
    """Counts and storage for one IDB column."""

    active: int
    inactive: int
    total_idbs: int
    size_each_bytes: int
    total_bytes: int


class Descriptor(TypedDict, total=False):
    """Sort index, hardware index or interface number, and state codes."""

    sort_index: int
    index: int
    current_state: str
    old_state: str
    shadow_state: str
    subblocks: dict[Subblock, int]


class ShowIdbResult(TypedDict):
    """Capacity, usage, and descriptors by interface and type."""

    software_idbs: Capacity
    micro_software_idbs: Capacity
    summary: dict[IdbKind, Summary]
    interfaces: dict[InterfaceName, dict[IdbType, Descriptor]]


def _capacity(lines: Lines, kind: str) -> Capacity:
    match = lines.expect(
        rf"Maximum number of {kind} IDBs {NUMBER}\.\s+In use {NUMBER}\."
    )
    entry = Capacity()
    if match[1]:
        entry["maximum"] = int(match[1])
    if match[2]:
        entry["in_use"] = int(match[2])
    return entry


def _summary(lines: Lines) -> dict[str, Summary]:
    columns = lines.expect(r"HWIDBs\s+SWIDBs\s+uHWIDBs\s+uSWIDBs")[0].split()
    counts = (rf"\s+{NUMBER}") * len(columns)
    result: dict[str, dict[str, int]] = {name: {} for name in columns}
    for label, key in (
        ("Active", "active"),
        ("Inactive", "inactive"),
        ("Total IDBs", "total_idbs"),
        (r"Size each \(bytes\)", "size_each_bytes"),
        ("Total bytes", "total_bytes"),
    ):
        row = lines.expect(label + counts)
        for i, name in enumerate(columns, 1):
            if row[i]:
                result[name][key] = int(row[i])
    return cast(dict[str, Summary], result)


def _descriptor(row: re.Match[str]) -> Descriptor:
    entry = Descriptor()
    if row[2]:
        entry["sort_index"] = int(row[2])
    if row[3]:
        entry["index"] = int(row[3])
    if has_value(row[4]):
        entry["current_state"] = row[4]
    if row[5] and has_value(row[5]):
        entry["old_state"] = row[5]
    if row[6] and has_value(row[6]):
        entry["shadow_state"] = row[6]
    if row[8] is None:
        return entry
    entry["subblocks"] = {}
    for item in row[8].split(", ") if row[8] else []:
        match = re.fullmatch(r"([^(),]+)\((\d+)\)", item)
        if not match:
            raise ValueError(f"Invalid IDB subblock: {row[0]}")
        add(entry["subblocks"], match[1], int(match[2]), row[0])
    return entry


def _legend(lines: Lines) -> None:
    if lines.take("Key: SIdx=Sort Index, Idx=hw_if_index or if_number"):
        lines.expect("St=Current State, O=Old State, Sh=Shadow State")
        lines.expect("A=Admindown, D=Down, G=Going Down, I=Init")
        lines.expect("R=Reset, T=Testing, U=Up, X=Deleted")
    lines.finish()


@register(OS.CISCO_IOSXE, "show idb")
class ShowIdbParser(BaseParser[ShowIdbResult, "ShowIdbResultWithNulls"]):
    """Parse show idb on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIdbResult:
        """Read summary columns, then group hardware and software rows per interface."""
        output = re.sub(r"(?m)(?<=\d)[ \t]*\r?\n[ \t]+(?=\()", " ", output)
        lines = Lines("\n".join(cli_lines(output)))
        result = ShowIdbResult(
            software_idbs=_capacity(lines, "Software"),
            micro_software_idbs=_capacity(lines, "Micro Software"),
            summary=_summary(lines),
            interfaces={},
        )
        lines.expect(r"Type SIdx Idx\s+St,O,Sh Interface Name \(subblocks\)")
        lines.expect("-+")
        pattern = (
            rf"(\S+)\s+{NUMBER}\s+{NUMBER}\s+([^,\s]+)(?:,([^,\s]*),([^,\s]*))?"
            rf"\s+({INTERFACE_NAME})(?:\s+\((.*)\))?"
        )
        while row := lines.take(pattern):
            name = canonical_interface_name(row[7], os=OS.CISCO_IOSXE)
            add(
                result["interfaces"].setdefault(name, {}),
                row[1],
                _descriptor(row),
                row[0],
            )
        _legend(lines)
        if not result["interfaces"]:
            raise ValueError("No IDB rows")
        return result
