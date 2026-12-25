"""Parse the single-VLAN IOS-XE view, with a per-VLAN Remote SPAN state."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.ios.show_vlan import (
    _BASIC_HEADER,
    _EXTENDED_HEADER,
    _PV_HEADER,
    PrivateVlanEntry,
    SecondaryVlanId,
    VlanEntry,
    _parse_private_vlan_line,
)
from muninn.parsers.iosxe._switching import columns, data_lines, reported
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_vlan_id import ShowVlanIdResultWithNulls


class SelectedVlan(VlanEntry):
    """The selected VLAN can report a Remote SPAN state."""

    remote_span: NotRequired[str]


class ShowVlanIdResult(TypedDict):
    """Parsed VLAN and private VLAN associations."""

    vlans: dict[VlanId, SelectedVlan]
    private_vlans: NotRequired[dict[SecondaryVlanId, PrivateVlanEntry]]


_NAME_COL = 5
_STATUS_COL = 38
_PORTS_COL = 48
_EXTENDED_COLUMNS = (
    "type",
    "said",
    "mtu",
    "parent",
    "ring_no",
    "bridge_no",
    "stp",
    "bridge_mode",
    "trans1",
    "trans2",
)


def _ports(line: str) -> list[str]:
    ports = []
    for raw in line.split(","):
        name = raw.strip()
        if reported(name):
            if not re.fullmatch(r"[A-Za-z][\w-]*\d+(?:/\d+)*(?::\d+)?(?:\.\d+)?", name):
                raise ValueError(f"Invalid VLAN port: {line}")
            ports.append(canonical_interface_name(name, os=OS.CISCO_IOSXE))
    return ports


def _basic(lines: list[str]) -> tuple[str, SelectedVlan]:
    if not lines or not re.match(r"^\d{1,4}\s", lines[0]):
        raise ValueError(f"Expected VLAN row: {lines[:1]}")
    row = lines[0]
    vlan = row[:4].strip()
    name = row[_NAME_COL:_STATUS_COL].strip()
    rest = lines[1:]
    # A long name can place the entire status and ports on the next line.
    if (
        rest
        and not rest[0][:_STATUS_COL].strip()
        and rest[0][_STATUS_COL:_PORTS_COL].strip()
    ):
        name, row, rest = row[_NAME_COL:].strip(), rest[0], rest[1:]
    status = row[_STATUS_COL:_PORTS_COL].strip()
    ports_text = row[_PORTS_COL:]
    if len(row) > _PORTS_COL and not row[_PORTS_COL - 1].isspace():
        status, _, ports_text = row[_STATUS_COL:].partition(" ")
    ports = _ports(ports_text)
    for line in rest:
        if line[:_PORTS_COL].strip():
            raise ValueError(f"Invalid VLAN row: {line}")
        ports.extend(_ports(line))
    entry = SelectedVlan(vlan_id=int(vlan), ports=ports)
    if reported(name):
        entry["name"] = name
    if reported(status):
        entry["status"] = status
    return vlan, entry


def _extended(lines: list[str], vlan: str, entry: SelectedVlan) -> None:
    if len(lines) != 2:
        raise ValueError(f"Unexpected extended VLAN rows: {lines[1:]}")
    line = lines[1]
    parts = line.split()
    if len(parts) != len(_EXTENDED_COLUMNS) + 1:
        starts = tuple(m.start() for m in re.finditer(r"\S+", lines[0]))
        parts = columns(line, starts)
    if parts[0] != vlan:
        raise ValueError(f"Unmatched extended VLAN row: {line}")
    try:
        for key, value in zip(_EXTENDED_COLUMNS, parts[1:], strict=True):
            if reported(value):
                cast(dict, entry)[key] = (
                    value if key in {"type", "stp", "bridge_mode"} else int(value)
                )
    except ValueError as error:
        raise ValueError(f"Invalid extended VLAN row: {line}") from error


def _sections(output: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = ""
    for line in data_lines(output, aligned=True):
        if line.startswith("---") and SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        if _BASIC_HEADER.fullmatch(line):
            key = "basic"
        elif _EXTENDED_HEADER.match(line):
            key = "extended"
        elif line == "Remote SPAN VLAN":
            key = "remote"
        elif _PV_HEADER.fullmatch(line):
            key = "private"
        elif current:
            sections[current].append(line)
            continue
        else:
            raise ValueError(f"Unexpected VLAN output: {line}")
        if key in sections:
            raise ValueError(f"Duplicate heading: {line}")
        current = key
        sections[key] = [line]
    return sections


def _private(lines: list[str]) -> dict[str, PrivateVlanEntry]:
    entries: dict[str, PrivateVlanEntry] = {}
    header = lines[0]
    for line in lines[1:]:
        try:
            entry = _parse_private_vlan_line(
                line,
                0,
                header.index("Secondary"),
                header.index("Type"),
                header.index("Ports"),
            )
        except ValueError as error:
            raise ValueError(f"Invalid private VLAN: {line}") from error
        if entry is None or str(entry["secondary"]) in entries:
            raise ValueError(f"Invalid or repeated private VLAN: {line}")
        entries[str(entry["secondary"])] = entry
    return entries


@register(
    OS.CISCO_IOSXE,
    r"show vlan id (?P<vlan_id>\d+)",
    doc_template="show vlan id <vlan-id>",
)
class ShowVlanIdParser(BaseParser[ShowVlanIdResult, "ShowVlanIdResultWithNulls"]):
    """Parse the single-VLAN view without changing the full table parser."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.VLAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVlanIdResult:
        """Merge only rows belonging to the selected VLAN."""
        sections = _sections(output)
        vlan, entry = _basic(sections.get("basic", [])[1:])
        result = ShowVlanIdResult(vlans={vlan: entry})
        if "extended" in sections:
            _extended(sections["extended"], vlan, entry)
        if "remote" in sections:
            states = sections["remote"][1:]
            if len(states) != 1:
                raise ValueError(f"Unexpected Remote SPAN VLAN rows: {states}")
            if reported(states[0].strip()):
                entry["remote_span"] = states[0].strip()
        if "private" in sections:
            result["private_vlans"] = _private(sections["private"])
        return result
