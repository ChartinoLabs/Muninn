"""Parser for Juniper Junos hardware inventory, detail, and extensive output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._chassis import PLACEHOLDER, ComponentName, check_new, lines, present

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_chassis_hardware import (
        ShowChassisHardwareResultWithNulls,
    )

Address = Annotated[str, SchemaDoc("Hexadecimal starting address of a row of bytes.")]


class Eeprom(TypedDict):
    """Assembly identification and hex records printed below an inventory row."""

    jedec_code: NotRequired[str]
    eeprom_version: NotRequired[str]
    part_number: NotRequired[str]
    serial_number: NotRequired[str]
    assembly_id: NotRequired[str]
    assembly_version: NotRequired[str]
    date: NotRequired[str]
    assembly_flags: NotRequired[str]
    id: NotRequired[str]
    version: NotRequired[str]
    board_information_record: NotRequired[dict[Address, str]]
    i2c_hex_data: NotRequired[dict[Address, str]]


class HardwareItem(TypedDict):
    """Schema for a single hardware inventory item."""

    version: NotRequired[str]
    part_number: NotRequired[str]
    serial_number: NotRequired[str]
    description: NotRequired[str]
    capacity_mb: NotRequired[int]
    model: NotRequired[str]
    vendor: NotRequired[str]
    die_revision: NotRequired[str]
    pcb_revision: NotRequired[str]
    manufacturer_id: NotRequired[str]
    eeprom: NotRequired[Eeprom]
    children: NotRequired[dict[ComponentName, "HardwareItem"]]


ShowChassisHardwareResult = dict[ComponentName, HardwareItem]

_HEADER = "Item Version Part number Serial number Description"
_ECHO = r"show chassis hardware (?:detail|extensive)(?: no-forwarding)?"
_COLUMNS = {
    "version": (17, 26),
    "part_number": (26, 39),
    "serial_number": (39, 57),
    "description": (57, None),
}
_EEPROM_ROWS = (
    re.compile(
        r"Jedec Code:\s+(?P<jedec_code>\S+)\s+EEPROM Version:\s+(?P<eeprom_version>\S+)"
    ),
    re.compile(r"(?:P/N:\s+(?P<part_number>\S+)\s+)?S/N:\s+(?P<serial_number>\S+)"),
    re.compile(
        r"Assembly ID:\s+(?P<assembly_id>\S+)\s+"
        r"Assembly Version:\s+(?P<assembly_version>\S+)"
    ),
    re.compile(r"Date:\s+(?P<date>\S+)\s+Assembly Flags:\s+(?P<assembly_flags>\S+)"),
    re.compile(r"ID:\s+(?P<id>.+)"),
    re.compile(r"Version:\s+(?P<version>.+)"),
)
_RECORDS = {
    "Board Information Record:": "board_information_record",
    "I2C Hex Data:": "i2c_hex_data",
}
_ADDRESS = re.compile(r"Address (0x[\da-fA-F]+):\s+([\da-fA-F]{2}(?: [\da-fA-F]{2})*)")

# Routing engine peripherals can run past the inventory column boundaries.
_PERIPHERAL = re.compile(
    r"(?:(?:ad|cd)\d+\s|usb\d+ \(addr |DIMM \d+ .*DIE REV-|CPU\s+Rev\. .*BUILTIN$)"
)
# Disk models are padded to 20 characters and may run past that width.
_DISK = re.compile(
    rf"((?:ad|cd)\d+)\s+(\d+|{PLACEHOLDER}) MB\s+(.{{20,}}?)\s+(\S+)(?:\s+(.+))?"
)
_USB = re.compile(r"(usb\d+ \(addr \d+\))\s+(.+? \d+)\s+(.+?)\s{2,}(\S+)")
_DIMM = re.compile(r"(DIMM \d+)\s+(\S+) DIE REV-(\S+) PCB REV-(\S+)\s+MFR ID-(\S+)")
_CPU = re.compile(r"CPU\s+(Rev\. \S+) (\S+)\s+BUILTIN")


def _peripheral(row: str) -> tuple[str, HardwareItem] | None:
    if disk := _DISK.fullmatch(row):
        item = HardwareItem(model=disk[3].strip())
        if _reported(disk[4]):
            item["serial_number"] = disk[4]
        if disk[5] and present(disk[5]):
            item["description"] = disk[5]
        if present(disk[2]):
            item["capacity_mb"] = int(disk[2])
        return disk[1], item
    if usb := _USB.fullmatch(row):
        return usb[1], HardwareItem(model=usb[2], vendor=usb[3], description=usb[4])
    if dimm := _DIMM.fullmatch(row):
        return dimm[1], HardwareItem(
            part_number=dimm[2],
            die_revision=dimm[3],
            pcb_revision=dimm[4],
            manufacturer_id=dimm[5],
        )
    if cpu := _CPU.fullmatch(row):
        return "CPU", HardwareItem(version=cpu[1], part_number=cpu[2])
    return None


def _reported(value: str) -> bool:
    return present(value) and value not in {"BUILTIN", "NON-JNPR"}


def _item(row: str, *, detailed: bool) -> tuple[int, str, HardwareItem]:
    text = row.strip()
    indent = len(row) - len(row.lstrip(" "))
    if detailed and _PERIPHERAL.match(text):
        peripheral = _peripheral(text)
        if peripheral is None:
            raise ValueError(f"Invalid peripheral: {row}")
        name, item = peripheral
        # VMX extensive output can align RE and FPC children at the left margin.
        return indent or 4, name, item
    if detailed and (mic := re.fullmatch(r"(MIC \d+)", row[:55].strip())) and row[55:]:
        description = row[55:].strip()
        return (
            indent or 4,
            mic[1],
            HardwareItem(description=description)
            if present(description)
            else HardwareItem(),
        )
    name = row[:17].strip()
    if (
        detailed
        and text != "Midplane"
        and (
            not name
            or len(row) <= 17
            or ":" in name
            or "  " in name
            or "  " not in text
        )
    ):
        raise ValueError(f"Invalid inventory row: {row}")
    return indent, name, _columns(row, detailed=detailed)


def _columns(row: str, *, detailed: bool) -> HardwareItem:
    data = {}
    for field, (start, end) in _COLUMNS.items():
        value = row[start:end].strip()
        if detailed:
            keep = _reported(value)
        else:
            keep = value and (
                field == "description" or value not in {"BUILTIN", "NON-JNPR"}
            )
        if keep:
            data[field] = value
    return cast(HardwareItem, data)


def _records(item: HardwareItem, rows: list[str]) -> None:
    fields: dict[str, object] = {}
    record = None
    for row in rows:
        if row in _RECORDS:
            key = _RECORDS[row]
            check_new(fields, key, row)
            record = fields[key] = {}
        elif match := _ADDRESS.fullmatch(row):
            if record is None:
                raise ValueError(f"Missing record header: {row}")
            check_new(record, match[1], row)
            record[match[1]] = match[2]
        else:
            for pattern in _EEPROM_ROWS:
                if match := pattern.fullmatch(row):
                    break
            else:
                raise ValueError(f"Invalid EEPROM field: {row}")
            for key, value in match.groupdict().items():
                check_new(fields, key, row)
                if value and _reported(value) and value != "00-00-0000":
                    fields[key] = value
    item["eeprom"] = cast(Eeprom, fields)


def _is_detailed(rows: list[str]) -> bool:
    """Keep the original fixed columns for plain inventory."""
    for row in rows:
        text = row.strip()
        if re.fullmatch(r"(?:\S+[>#]\s*)?show chassis hardware", text, re.I):
            return False
        if re.fullmatch(rf"(?:\S+[>#]\s*)?{_ECHO}", text, re.I):
            return True
        if text.startswith("Jedec Code:"):
            return True
        # In plain inventory the CPU revision is in the normal version column.
        if _PERIPHERAL.match(text) and not row.startswith("Rev.", 17):
            return True
    return False


def _inventory(rows: list[str], *, detailed: bool) -> Iterator[tuple[str, list[str]]]:
    i = 0
    while i < len(rows):
        row = rows[i]
        i += 1
        if " ".join(row.split()) in {"Hardware inventory:", _HEADER}:
            continue
        records = []
        # An EEPROM label precedes the colon. Descriptions can also contain colons.
        while (
            detailed and i < len(rows) and re.match(r"\s*(?:[\w/]+ )*[\w/]+:", rows[i])
        ):
            records.append(rows[i].strip())
            i += 1
        yield row, records


@register(OS.JUNIPER_JUNOS, "show chassis hardware extensive no-forwarding")
@register(OS.JUNIPER_JUNOS, "show chassis hardware extensive")
@register(OS.JUNIPER_JUNOS, "show chassis hardware detail no-forwarding")
@register(OS.JUNIPER_JUNOS, "show chassis hardware detail")
@register(OS.JUNIPER_JUNOS, "show chassis hardware")
class ShowChassisHardwareParser(
    BaseParser[ShowChassisHardwareResult, "ShowChassisHardwareResultWithNulls"]
):
    """Parse Junos hardware inventory and optional assembly records."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INVENTORY})

    @classmethod
    def parse(cls, output: str) -> ShowChassisHardwareResult:
        """Nest components by indentation and attach records to the preceding item."""
        result: ShowChassisHardwareResult = {}
        stack: list[tuple[int, HardwareItem]] = []
        rows = output.splitlines()
        detailed = _is_detailed(rows)
        if detailed:
            rows = lines(output, _ECHO)
        for row, records in _inventory(rows, detailed=detailed):
            indent, name, item = _item(row, detailed=detailed)
            if not name:
                continue
            indent //= 2
            while stack and stack[-1][0] >= indent:
                stack.pop()
            parent = stack[-1][1].setdefault("children", {}) if stack else result
            if detailed:
                check_new(parent, name, row)
            parent[name] = item
            stack.append((indent, item))
            if records:
                _records(item, records)
        if not result:
            raise ValueError("No hardware items found in output")
        return result
