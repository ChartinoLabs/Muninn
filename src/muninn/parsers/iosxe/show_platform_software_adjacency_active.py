"""Parse IOS-XE active FP and RP adjacency objects."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import CELL, add, blocks, cli_lines, is_placeholder
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_adjacency_active import (
        ShowPlatformSoftwareAdjacencyActiveResultWithNulls,
    )


AdjacencyId = Annotated[str, SchemaDoc("Hexadecimal adjacency ID.")]


class Adjacency(TypedDict):
    """Adjacency encapsulation, forwarding behavior, and processor handles."""

    decimal_id: NotRequired[int]
    interface: NotRequired[str]
    if_index: NotRequired[int]
    link_type: NotRequired[str]
    encap: NotRequired[str]
    encap_length: NotRequired[int]
    encap_type: NotRequired[str]
    mtu: NotRequired[int]
    flags: NotRequired[list[str]]
    incomplete_behavior_type: NotRequired[str]
    fixup: NotRequired[str]
    fixup_flags_2: NotRequired[str]
    nexthop_addr: NotRequired[str]
    ip_frr_type: NotRequired[str]
    ip_frr_index: NotRequired[int]
    aom_id: NotRequired[int]
    hw_handle: NotRequired[str]
    hw_handle_state: NotRequired[str]
    om_handle: NotRequired[str]


class ShowPlatformSoftwareAdjacencyActiveResult(TypedDict):
    """Printed object count and adjacencies by ID."""

    number_of_adjacency_objects: NotRequired[int]
    adjacencies: dict[AdjacencyId, Adjacency]


_HEADER = rf"Adjacency id: (0x[\da-fA-F]+) \(({NUMBER})\)"
_FIELDS = (
    re.compile(
        rf"Interface: (?P<interface>{CELL}), IF index: (?P<if_index>{NUMBER}), "
        rf"Link Type: (?P<link_type>{CELL})"
    ),
    re.compile(rf"Encap: (?P<encap>{CELL})"),
    re.compile(
        rf"Encap Length: (?P<encap_length>{NUMBER}), Encap Type: "
        rf"(?P<encap_type>{CELL}), "
        rf"MTU: (?P<mtu>{NUMBER})"
    ),
    re.compile(r"Flags: (?P<flags>.+)"),
    re.compile(r"Incomplete behavior type: (?P<incomplete_behavior_type>.+)"),
    re.compile(r"Fixup: (?P<fixup>.+)"),
    re.compile(r"Fixup_Flags_2: (?P<fixup_flags_2>.+)"),
    re.compile(rf"Nexthop addr: (?P<nexthop_addr>{CELL})"),
    re.compile(rf"IP FRR (?P<ip_frr_type>{CELL}) (?P<ip_frr_index>{NUMBER})"),
    re.compile(
        rf"aom id: (?P<aom_id>{NUMBER}), HW handle: (?P<hw_handle>{CELL}) "
        r"\((?P<hw_handle_state>.+)\)"
    ),
    re.compile(rf"OM handle: (?P<om_handle>{CELL})"),
)


def _value(key: str, value: str) -> str | int | list[str]:
    if key in {"if_index", "encap_length", "mtu", "ip_frr_index", "aom_id"}:
        return int(value)
    if key == "interface":
        return canonical_interface_name(value, os=OS.CISCO_IOSXE)
    if key == "flags":
        return [
            flag.strip()
            for flag in value.split(",")
            if not is_placeholder(flag.strip())
        ]
    return value


def _entry(header: re.Match[str], rows: list[str]) -> Adjacency:
    fields: dict[str, str] = {}
    for line in rows:
        for pattern in _FIELDS:
            if match := pattern.fullmatch(line):
                for key, value in match.groupdict().items():
                    add(fields, key, value, line)
                break
        else:
            raise ValueError(f"Unexpected adjacency field: {line}")
    entry = {
        key: _value(key, value)
        for key, value in fields.items()
        if not is_placeholder(value)
    }
    if not is_placeholder(header[2]):
        entry["decimal_id"] = int(header[2])
    return cast(Adjacency, entry)


@register(OS.CISCO_IOSXE, "show platform software adj fp active")
@register(OS.CISCO_IOSXE, "show platform software adjacency rp active")
class ShowPlatformSoftwareAdjacencyActiveParser(
    BaseParser[
        ShowPlatformSoftwareAdjacencyActiveResult,
        "ShowPlatformSoftwareAdjacencyActiveResultWithNulls",
    ]
):
    """Read active FP and RP adjacency objects."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareAdjacencyActiveResult:
        """Parse active FP and RP adjacency objects."""
        lines = cli_lines(output)
        if not lines or not (
            count := re.fullmatch(rf"Number of adjacency objects: ({NUMBER})", lines[0])
        ):
            raise ValueError(f"Expected adjacency count: {lines[:1]}")
        entries: dict[str, Adjacency] = {}
        for header, rows in blocks(lines[1:], _HEADER):
            add(entries, header[1], _entry(header, rows), header[0])
        if not entries and count[1] != "0":
            raise ValueError(f"Missing adjacency objects: {lines[0]}")
        result = ShowPlatformSoftwareAdjacencyActiveResult(adjacencies=entries)
        if not is_placeholder(count[1]):
            result["number_of_adjacency_objects"] = int(count[1])
        return result
