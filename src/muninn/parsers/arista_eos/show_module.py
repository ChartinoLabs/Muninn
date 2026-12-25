"""Parser for 'show module' on Arista EOS."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated
from muninn.patterns import MAC_ADDRESS_COLON, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import ModuleNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.arista_eos.show_module import ShowModuleResultWithNulls


class ModuleEntry(TypedDict):
    """Inventory and operational details for one chassis module."""

    ports: NotRequired[int]
    card_type: str
    model: NotRequired[str]
    serial_number: NotRequired[str]
    mac_address_start: NotRequired[str]
    mac_address_end: NotRequired[str]
    hardware_version: NotRequired[str]
    software_version: NotRequired[str]
    status: NotRequired[str]
    uptime: NotRequired[str]


class ShowModuleResult(TypedDict):
    """Chassis modules including fabric modules."""

    modules: dict[ModuleNumber, ModuleEntry]


_INVENTORY = re.compile(r"(\S+)\s+(\S+)\s+(.+)")
_VERSIONS = re.compile(
    rf"(\S+)\s+(?:({MAC_ADDRESS_COLON})\s+-\s+({MAC_ADDRESS_COLON})(?:\s+|$))?"
    r"(\S+)?(?:\s+(\S+))?"
)
_STATUS = re.compile(r"(\S+)\s+(\S+)(?:\s+(.+))?")
_TABLES = {
    "Module Ports Card Type Model Serial No.": _INVENTORY,
    "Module MAC addresses Hw Sw": _VERSIONS,
    "Module Status Uptime": _STATUS,
}


def _inventory(row: re.Match[str], header: str) -> ModuleEntry:
    # Card type can contain spaces. A blank serial must not move its last
    # word into Model, or move the model into Serial No.
    model_start = header.index("Model")
    serial_start = header.index("Serial")
    card = row.string[row.start(3) : model_start].strip()
    tail = row.string[model_start:]
    model, _, serial = tail.strip().partition(" ")
    if tail and not row.string[model_start:serial_start].strip():
        model, serial = "", tail
    serial = serial.strip()
    if not card or len(serial.split()) > 1:
        raise ValueError(f"Invalid module inventory: {row.string}")
    entry = ModuleEntry(card_type=card)
    if populated(row[2]):
        if not row[2].isdecimal():
            raise ValueError(f"Invalid port count: {row.string}")
        entry["ports"] = int(row[2])
    if populated(model):
        entry["model"] = model
    if populated(serial):
        entry["serial_number"] = serial
    return entry


def _add_row(modules: dict[str, ModuleEntry], row: re.Match[str], header: str) -> None:
    name = row[1]
    if row.re is _INVENTORY:
        modules[name] = _inventory(row, header)
        return
    if name not in modules:
        raise ValueError(f"Missing module inventory for: {row.string}")
    entry = modules[name]
    if row.re is _VERSIONS:
        if row[2]:
            entry["mac_address_start"] = row[2]
            entry["mac_address_end"] = row[3]
        hw, sw = row[4], row[5]
        if hw and not sw and row.start(4) >= header.index("Sw"):
            hw, sw = None, hw
        if populated(hw):
            entry["hardware_version"] = hw
        if populated(sw):
            entry["software_version"] = sw
    else:
        if populated(row[2]):
            entry["status"] = row[2]
        if populated(row[3]):
            entry["uptime"] = row[3]


@register(OS.ARISTA_EOS, "show module")
class ShowModuleParser(BaseParser[ShowModuleResult, "ShowModuleResultWithNulls"]):
    """Parse the EOS inventory, version, and status tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowModuleResult:
        """Join the tables by module number or fabric name."""
        modules: dict[str, ModuleEntry] = {}
        table = None
        heading = ""
        seen: set[tuple[re.Pattern[str], str]] = set()
        for raw in cli_lines(output, cls.command):
            line = raw.strip()
            if SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if header := _TABLES.get(" ".join(line.split())):
                table = header
                heading = line
                continue
            if table is None or not (row := table.fullmatch(line)):
                raise ValueError(f"Invalid module row: {line}")
            if (table, row[1]) in seen:
                raise ValueError(f"Duplicate module row: {line}")
            seen.add((table, row[1]))
            _add_row(modules, row, heading)
        if not modules:
            raise ValueError("No module inventory found")
        return {"modules": modules}
