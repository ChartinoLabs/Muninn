"""Parse 'show mobility anchor' on Cisco AireOS."""

from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    WlanId,
    cells,
    heading,
    lines,
    match,
    put,
    sections,
    table,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_mobility_anchor import (
        ShowMobilityAnchorResultWithNulls,
    )


GlanId = Annotated[str, SchemaDoc("GLAN ID.")]
AnchorAddress = Annotated[str, SchemaDoc("Mobility anchor IP address.")]


class Anchor(TypedDict, total=False):
    """Anchor reachability and any printed priority."""

    status: str
    priority: int


class ShowMobilityAnchorResult(TypedDict, total=False):
    """Mobility anchor export list."""

    wlans: dict[WlanId, dict[AnchorAddress, Anchor]]
    glans: dict[GlanId, dict[AnchorAddress, Anchor]]


_WLAN = "WLAN ID IP Address Status Priority"
_GLAN = "GLAN ID IP Address Status"


def _anchors(title: str, rows: list[str]) -> dict:
    entries: dict = {}
    pattern = r"(\d+)\s+(\S+)(?:\s+(.+?))?"
    columns: list[Field] = ["status"]
    if title == _WLAN:
        pattern += r"\s+(\S+)"
        columns.append(("priority", int))
    for row in table([title, *rows], title):
        entry = match(pattern, row, divider=rows[0])
        try:
            ip_address(entry[2])
        except ValueError as exc:
            raise ValueError(f"Invalid anchor IP: {row}") from exc
        put(
            entries.setdefault(entry[1], {}),
            entry[2],
            cells(row, columns, entry.groups()[2:]),
            row,
        )
    return entries


@register(OS.CISCO_AIREOS, "show mobility anchor")
class ShowMobilityAnchorParser(
    BaseParser[ShowMobilityAnchorResult, "ShowMobilityAnchorResultWithNulls"]
):
    """Parse 'show mobility anchor'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowMobilityAnchorResult:
        """Separate WLAN and guest LAN anchors by ID and address."""
        groups = sections(lines(output), {_WLAN, _GLAN})
        preamble = groups.pop("")
        if [heading(row) for row in preamble] != [
            "Mobility Anchor Export List",
            "Priority number, 1=Highest priority and 3=Lowest priority(default).",
        ]:
            raise ValueError(f"Invalid mobility anchor heading: {preamble}")
        result = ShowMobilityAnchorResult()
        if _WLAN in groups:
            result["wlans"] = _anchors(_WLAN, groups[_WLAN])
        if _GLAN in groups:
            result["glans"] = _anchors(_GLAN, groups[_GLAN])
        if not result:
            raise ValueError("Missing mobility anchors")
        return result
