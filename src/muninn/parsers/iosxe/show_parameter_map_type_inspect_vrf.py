"""Parse IOS-XE show parameter-map type inspect-vrf output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_parameter_map_type_inspect_vrf import (
        ShowParameterMapTypeInspectVrfResultWithNulls,
    )

Protocol = Annotated[
    str, SchemaDoc("Protocol with a separate incomplete session limit.")
]


class VrfParameters(TypedDict):
    """Session limits and aging settings for one VRF."""

    refcount: NotRequired[int]
    total_session: NotRequired[int | str]
    aggressive_aging: NotRequired[list[str]]
    tcp_syn_flood_limit: NotRequired[int | str]
    alert: NotRequired[str]
    max_incomplete: NotRequired[int | str]
    max_incomplete_by_protocol: NotRequired[dict[Protocol, int | str]]


class ShowParameterMapTypeInspectVrfResult(TypedDict):
    """Inspection parameters by VRF."""

    vrfs: dict[VrfName, VrfParameters]


def _limit(value: str) -> int | str:
    return int(value) if value.isdecimal() else value


def _aging(lines: Lines, entry: VrfParameters) -> None:
    # Aging is printed separately after total_session and max_incomplete.
    if value := lines.value(r"aggressive aging (.+)"):
        entry.setdefault("aggressive_aging", []).append(value)


def _parameters(lines: Lines, refcount: str | None) -> VrfParameters:
    entry = VrfParameters()
    if refcount:
        entry["refcount"] = int(refcount)
    if total := lines.value(r"total_session\s+((?i:not set)|\S+)"):
        entry["total_session"] = _limit(total)
    _aging(lines, entry)
    if limit := lines.value(r"tcp syn_flood_limit\s+((?i:not set)|\S+)"):
        entry["tcp_syn_flood_limit"] = _limit(limit)
    if alert := lines.value(r"alert (.+)"):
        entry["alert"] = alert
    if maximum := lines.value(r"max_incomplete\s+((?i:not set)|\S+)"):
        entry["max_incomplete"] = _limit(maximum)
    _aging(lines, entry)
    seen: set[str] = set()
    while row := lines.take(r"max_incomplete\s+(\S+)\s+((?i:not set)|\S+)"):
        if row[1] in seen:
            raise ValueError(f"Duplicate protocol: {row[0]}")
        seen.add(row[1])
        if has_value(row[2]):
            entry.setdefault("max_incomplete_by_protocol", {})[row[1]] = _limit(row[2])
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show parameter-map type inspect-vrf (?P<vrf>[^\s|]+)",
    doc_template="show parameter-map type inspect-vrf <vrf>",
)
class ShowParameterMapTypeInspectVrfParser(
    BaseParser[
        ShowParameterMapTypeInspectVrfResult,
        "ShowParameterMapTypeInspectVrfResultWithNulls",
    ]
):
    """Parse show parameter-map type inspect-vrf output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowParameterMapTypeInspectVrfResult:
        """Read the reported parameter-map type inspect-vrf data."""
        lines = Lines(command_body(output, r"show parameter-map type inspect-vrf \S+"))
        vrfs: dict[str, VrfParameters] = {}
        while lines.rows:
            header = lines.expect(
                rf"parameter-map type inspect-vrf (\S+)(?:\s+\(refcount = {NUMBER}\))?"
            )
            add(vrfs, header[1], _parameters(lines, header[2]), header[0])
        return ShowParameterMapTypeInspectVrfResult(vrfs=vrfs)
