"""Parse IOS-XE show parameter-map type inspect-zone output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_parameter_map_type_inspect_zone import (
        ShowParameterMapTypeInspectZoneResultWithNulls,
    )

ZoneName = Annotated[str, SchemaDoc("Inspection zone name.")]


class ZoneParameters(TypedDict, total=False):
    """Inspection settings for a zone."""

    tcp_syn_flood_rate: int
    max_destination: int
    alert: str
    threat_detection: str


class ShowParameterMapTypeInspectZoneResult(TypedDict):
    """Inspection parameters by zone."""

    zones: dict[ZoneName, ZoneParameters]


def _parameters(lines: Lines) -> ZoneParameters:
    entry = ZoneParameters()
    if (rate := lines.number(r"tcp syn-flood-rate (.+)")) is not None:
        entry["tcp_syn_flood_rate"] = rate
    if (maximum := lines.number(r"max-destination (.+)")) is not None:
        entry["max_destination"] = maximum
    if alert := lines.value(r"alert (.+)"):
        entry["alert"] = alert
    if threat := lines.value(r"threat detection (.+)"):
        entry["threat_detection"] = threat
    return entry


@register(OS.CISCO_IOSXE, "show parameter-map type inspect-zone")
@register(
    OS.CISCO_IOSXE,
    r"show parameter-map type inspect-zone (?P<zone>[^\s|]+)",
    doc_template="show parameter-map type inspect-zone <zone>",
)
class ShowParameterMapTypeInspectZoneParser(
    BaseParser[
        ShowParameterMapTypeInspectZoneResult,
        "ShowParameterMapTypeInspectZoneResultWithNulls",
    ]
):
    """Parse show parameter-map type inspect-zone output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowParameterMapTypeInspectZoneResult:
        """Read the reported parameter-map type inspect-zone data."""
        lines = Lines(
            command_body(output, r"show parameter-map type inspect-zone(?: \S+)?")
        )
        zones: dict[str, ZoneParameters] = {}
        while lines.rows:
            zone = lines.expect(r"parameter-map type inspect-zone (\S+)")
            add(zones, zone[1], _parameters(lines), zone[0])
        return ShowParameterMapTypeInspectZoneResult(zones=zones)
