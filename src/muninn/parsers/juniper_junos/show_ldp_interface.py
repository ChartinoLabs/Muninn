"""Parser for Junos 'show ldp interface' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._mpls_fields import insert, junos_lines, store_fields
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_ldp_interface import (
        ShowLdpInterfaceResultWithNulls,
    )


class LdpInterfaceEntry(TypedDict):
    """An LDP interface and its optional hello parameters."""

    interface: str
    address: NotRequired[str]
    label_space_id: NotRequired[str]
    neighbor_count: NotRequired[int]
    next_hello: NotRequired[int | str]
    hello_interval: NotRequired[int]
    hold_time: NotRequired[int]
    transport_address: NotRequired[str]


class ShowLdpInterfaceResult(TypedDict):
    """LDP interfaces indexed by logical interface name."""

    interfaces: dict[InterfaceName, LdpInterfaceEntry]


_ROW = re.compile(
    rf"([A-Za-z]\S*\d\S*)\s+(?:({IPV4_ADDRESS}|[^\d\s]\S*)\s+)?"
    rf"({IPV4_ADDRESS}:\d+|[^\d\s]\S*)"
    r"(?:\s+(\S+)(?:\s+(\S+))?)?"
)
_DETAIL = re.compile(
    r"Hello interval:\s+(?P<hello_interval>\S+),\s+Hold time:\s+(?P<hold_time>\S+),"
    r"\s+Transport address:\s+(?P<transport_address>\S+)"
)


def _entry(row: re.Match[str], next_column: int | None) -> LdpInterfaceEntry:
    interface = canonical_interface_name(row[1], os=OS.JUNIPER_JUNOS)
    entry = LdpInterfaceEntry(interface=interface)
    if populated(row[3]):
        if not re.fullmatch(rf"{IPV4_ADDRESS}:\d+", row[3]):
            raise ValueError(f"Invalid LDP label space ID: {row[0]}")
        entry["label_space_id"] = row[3]
    if populated(row[2]):
        if not re.fullmatch(IPV4_ADDRESS, row[2]):
            raise ValueError(f"Invalid LDP interface address: {row[0]}")
        entry["address"] = row[2]
    count, hello = row[4], row[5]
    if hello is None and next_column is not None and row.start(4) >= next_column:
        count, hello = None, count
    if populated(count):
        if not count.isdecimal():
            raise ValueError(f"Invalid LDP neighbor count: {row[0]}")
        entry["neighbor_count"] = int(count)
    if populated(hello):
        entry["next_hello"] = int(hello) if hello.isdecimal() else hello
    return entry


def _rows(output: str) -> Iterator[tuple[str, int | None]]:
    lines = iter(junos_lines(output, r"show ldp interface \S+(?: detail)?"))
    next_column = None
    first_width = label_column = count_column = 0
    for line in lines:
        heading = " ".join(line.split())
        if heading == "count hello":
            continue
        if heading in {
            "Interface Address Label space ID Nbr Next",
            "Interface Label space ID Nbr count Next hello",
        }:
            next_column = line.index("Next")
            label_column = line.index("Label")
            count_column = line.index("Nbr")
            first_width = line.index("Address" if "Address" in line else "Label")
            continue
        # A long name can wrap or touch the first address.
        shift = 0
        if re.fullmatch(r"[A-Za-z]\S*\d\S*", line):
            shift = len(line) + 1 - first_width
            line += " " + next(lines, "")
        elif (
            first_width
            and len(line.split()[0]) > first_width
            and re.match(rf"{IPV4_ADDRESS}(?::\d+)?\s", line[first_width:])
        ):
            line = line[:first_width] + " " + line[first_width:]
            shift = 1
        # The address layout places the data one space left of the heading.
        label = label_column + shift
        if line[label : count_column + shift - 1].isspace() and label_column:
            line = line[:label] + "-" + line[label + 1 :]
        yield line, next_column + shift if next_column is not None else None


@register(
    OS.JUNIPER_JUNOS,
    r"show ldp interface (?P<interface>[A-Za-z][^\s|]*\d[^\s|]*) detail",
    doc_template="show ldp interface <interface> detail",
)
@register(
    OS.JUNIPER_JUNOS,
    r"show ldp interface (?P<interface>[A-Za-z][^\s|]*\d[^\s|]*)",
    doc_template="show ldp interface <interface>",
)
class ShowLdpInterfaceParser(
    BaseParser[ShowLdpInterfaceResult, "ShowLdpInterfaceResultWithNulls"]
):
    """Parse Junos 'show ldp interface' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MPLS})

    @classmethod
    def parse(cls, output: str) -> ShowLdpInterfaceResult:
        """Parse either table heading and attach details to the preceding interface."""
        interfaces: dict[str, LdpInterfaceEntry] = {}
        entry = None
        for line, next_column in _rows(output):
            if row := _ROW.fullmatch(line):
                entry = _entry(row, next_column)
                insert(interfaces, entry["interface"], entry, line)
            elif entry is not None and (detail := _DETAIL.fullmatch(line)):
                store_fields(cast(dict[str, object], entry), detail, LdpInterfaceEntry)
                entry = None
            else:
                raise ValueError(f"Invalid LDP interface row: {line}")
        if not interfaces:
            raise ValueError("No LDP interfaces found")
        return ShowLdpInterfaceResult(interfaces=interfaces)
