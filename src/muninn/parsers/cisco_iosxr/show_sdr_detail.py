"""Parse IOS-XR show sdr detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import columns, integers, table_row
from muninn.registry import register
from muninn.schema import NodeLocation, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_sdr_detail import ShowSdrDetailResultWithNulls


SdrName = Annotated[str, SchemaDoc("Secure domain router name.")]
NodeType = Annotated[str, SchemaDoc("Inventory type at this node location.")]


class InventoryEntry(TypedDict):
    """Node and redundancy status."""

    node_state: NotRequired[str]
    red_state: NotRequired[str]
    partner_name: NotRequired[str]


class SdrEntry(TypedDict):
    """Secure domain router information and inventory."""

    sdr_id: NotRequired[int]
    dsdrsc_node: NotRequired[str]
    dsdrsc_partner_node: NotRequired[str]
    primary_node1: NotRequired[str]
    primary_node2: NotRequired[str]
    mac_address: NotRequired[str]
    lead_primary: NotRequired[str]
    lead_backup: NotRequired[str]
    inventory: NotRequired[dict[NodeLocation, dict[NodeType, InventoryEntry]]]


class ShowSdrDetailResult(TypedDict):
    """Secure domain routers by name."""

    sdrs: dict[SdrName, SdrEntry]


_FIELDS = {
    "dSDRsc node": "dsdrsc_node",
    "dSDRsc partner node": "dsdrsc_partner_node",
    "primary node1": "primary_node1",
    "primary node2": "primary_node2",
    "mac addr": "mac_address",
    "SDR lead (Primary)": "lead_primary",
    "SDR lead (Backup)": "lead_backup",
}


def _node(line: str, heading: str) -> tuple[str, str, InventoryEntry]:
    # A lone trailing column may be either RedState or PartnerName.
    row = re.fullmatch(r"(\S+)\s+(\S+/\S+)\s+(.+)", line)
    if not row:
        raise ValueError(line)
    # The two captured headings use different widths. Align relative to the
    # state column when a long type has pushed the location to the right.
    state_start = max(heading.index("NodeState"), row.end(2) + 1)
    red_start = state_start + heading.index("RedState") - heading.index("NodeState")
    partner_start = (
        state_start + heading.index("PartnerName") - heading.index("NodeState")
    )
    state, red, partner = columns(
        line[state_start:], red_start - state_start, partner_start - state_start
    )
    if row.start(3) < state_start or "  " in state or "  " in red or " " in partner:
        parts = re.split(r"\s{2,}", row[3], maxsplit=2)
        state, red, partner = (parts + ["", ""])[:3]
        if len(parts) == 2 and line.rindex(red) >= partner_start:
            partner, red = red, ""
    if " " in partner:
        raise ValueError(line)
    entry = InventoryEntry()
    if state and not placeholder(state):
        entry["node_state"] = state
    if red and red != "Not-known" and not placeholder(red):
        entry["red_state"] = red
    if partner and not placeholder(partner):
        entry["partner_name"] = partner
    return row[2], row[1], entry


def _inventory(lines: Lines) -> dict[str, dict[str, InventoryEntry]]:
    if lines.take("SDR Inventory"):
        lines.require("-+")
    heading = lines.require(r"Type\s+NodeName\s+NodeState\s+RedState\s+PartnerName")
    lines.require("-+")
    inventory: dict[str, dict[str, InventoryEntry]] = {}
    while lines.line and not lines.line.startswith("SDR "):
        line = table_row(lines, r"\S+")
        location, kind, entry = _node(line, heading[0])
        types = inventory.setdefault(location, {})
        check_new(types, kind, line)
        types[kind] = entry
    if not inventory:
        raise ValueError("No SDR inventory rows")
    return inventory


def _router(lines: Lines) -> tuple[str, SdrEntry]:
    lines.require(r"SDR (?:Information:|information)")
    lines.require(r"[_-]+")
    sdr_id = lines.require(r"SDR(?:_id| ID)\s*:\s*(\S+)")
    name = lines.require(r"SDR[ _]name\s*:\s*(\S+)")
    values: dict[str, str] = {}
    while row := lines.take(r"(.+?)\s*:\s*(\S+)"):
        if row[1] not in _FIELDS:
            raise ValueError(row[0])
        key = _FIELDS[row[1]]
        check_new(values, key, row[0])
        values[key] = row[2]
    fields: dict[str, object] = {k: v for k, v in values.items() if not placeholder(v)}
    fields.update(integers(sdr_id[0], sdr_id=sdr_id[1]))
    if lines.line == "SDR Inventory" or lines.line.startswith("Type "):
        fields["inventory"] = _inventory(lines)
    return name[1], cast(SdrEntry, fields)


@register(OS.CISCO_IOSXR, "show sdr detail")
class ShowSdrDetailParser(
    BaseParser[ShowSdrDetailResult, "ShowSdrDetailResultWithNulls"]
):
    """Parse show sdr detail on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowSdrDetailResult:
        """Return sdr detail data from the CLI output."""
        lines = Lines(without_prompt(output))
        sdrs: dict[str, SdrEntry] = {}
        while lines.line:
            name, entry = _router(lines)
            check_new(sdrs, name, f"SDR name {name}")
            sdrs[name] = entry
        if not sdrs:
            raise ValueError("No SDR information")
        return {"sdrs": sdrs}
