"""Parse IOS-XE 'show beacon all' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

from ._fields import add, is_placeholder
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_beacon_all import BeaconResultWithNulls

SlotNumber = Annotated[str, SchemaDoc("Chassis slot number.")]
PowerSupplyNumber = Annotated[str, SchemaDoc("Power supply number.")]


class Beacon(TypedDict, total=False):
    """Beacon status and optional active marker."""

    beacon_status: str
    is_active: bool


class BeaconResult(TypedDict, total=False):
    """Beacon status for the stack or chassis components."""

    switches: dict[SwitchNumber, Beacon]
    slots: dict[SlotNumber, Beacon]
    power_supplies: dict[PowerSupplyNumber, Beacon]
    fantray_beacon: str


def _table(lines: Lines) -> dict[str, Beacon]:
    lines.expect("-+")
    entries: dict[str, Beacon] = {}
    while row := lines.take(r"(\*?)(\d+)(?:\s+(.+))?"):
        entry: Beacon = {}
        if row[1]:
            entry["is_active"] = True
        if row[3] and not is_placeholder(row[3]):
            entry["beacon_status"] = row[3]
        add(entries, row[2], entry, row[0])
    if not entries:
        raise ValueError(f"Expected beacon row: {lines.next_line}")
    lines.take("-+")
    return entries


@register(OS.CISCO_IOSXE, "show beacon all")
class ShowBeaconAllParser(BaseParser[BeaconResult, "BeaconResultWithNulls"]):
    """Parse stack and chassis beacon tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> BeaconResult:
        """Keep separate numbering for each hardware type."""
        lines = Lines(output, cls.command)
        lines.take(cls.command)
        result: BeaconResult = {}
        if lines.take(r"Switch#\s+Beacon Status"):
            result["switches"] = _table(lines)
        else:
            lines.expect(r"Slot#\s+Beacon Status")
            result["slots"] = _table(lines)
            if lines.take(r"Power-Supply#\s+Beacon Status"):
                result["power_supplies"] = _table(lines)
            if status := lines.value(r"FANTRAY BEACON:\s+(.+)"):
                result["fantray_beacon"] = status
        lines.finish()
        return result
