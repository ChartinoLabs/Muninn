"""Parse Ruckus FastIron 'show version' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.ruckus_fastiron._fastiron import (
    blocks,
    fields,
    insert,
    lines,
    match_row,
    number,
    take,
)
from muninn.registry import register
from muninn.schema import ModuleNumber, SchemaDoc, SwitchNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.ruckus_fastiron.show_version import ShowVersionResultWithNulls


ComponentId = Annotated[str, SchemaDoc("Packet engine or ASIC number.")]


class Component(TypedDict):
    """Packet engine or ASIC identification."""

    type: NotRequired[str]
    revision: NotRequired[str]
    chip: NotRequired[str]


class Slot(TypedDict):
    """Installed module and licensing information."""

    module: str
    serial_number: NotRequired[str]
    license: NotRequired[str]
    license_id: NotRequired[str]
    software_package: NotRequired[str]
    current_license: NotRequired[str]
    p_engines: NotRequired[dict[ComponentId, Component]]
    p_asics: NotRequired[dict[ComponentId, Component]]


class BootImage(TypedDict):
    """Boot monitor or compressed boot code."""

    size: int
    version: str
    label: str
    compiled_on: NotRequired[str]


class Unit(TypedDict):
    """Software, modules, and uptime for one stack unit."""

    compiled_on: str
    label: str
    image_size_bytes: int
    image_source: str
    image: str
    image_format: NotRequired[str]
    software_version: str
    compressed_primary_boot_code: NotRequired[BootImage]
    slots: NotRequired[dict[ModuleNumber, Slot]]
    uptime: NotRequired[str]


class ShowVersionResult(TypedDict):
    """Stack software, hardware inventory, memory, and startup information."""

    copyright: str
    units: dict[SwitchNumber, Unit]
    boot_monitor: NotRequired[BootImage]
    hardware: str
    processor_mhz: int
    processor: str
    architecture: str
    bus_mhz: int
    flash_memory_kb: NotRequired[int]
    boot_flash_memory_kb: NotRequired[int]
    code_flash_memory_mb: NotRequired[int]
    dram_mb: NotRequired[int]
    system_started_at: NotRequired[str]
    started: NotRequired[str]
    stack_unit_id: NotRequired[int]
    bootup_role: NotRequired[str]


_BOOT = r" size = (\d+), Version:\s*(\S+) \((.+)\)"
_UNIT = r"UNIT (\d+): compiled on (.+) labeled as (\S+)"
_SLOT = r"UNIT (\d+): SL (\d+): (.+)"
_CPU = r"(\d+) MHz (.+?) processor (\S+?),? (\d+) MHz bus"


def _boot(row: re.Match[str]) -> BootImage:
    return BootImage(size=int(row[1]), version=row[2], label=row[3])


def _software(rows: list[str]) -> dict[str, Unit]:
    units: dict[str, Unit] = {}
    while rows and rows[0].startswith("UNIT "):
        header = take(rows, _UNIT)
        image = take(rows, r"\((\d+) bytes\) from (\S+) (\S+)(?: \((.+)\))?")
        version = take(rows, r"SW: Version (\S+)")
        unit = Unit(
            compiled_on=header[2],
            label=header[3],
            image_size_bytes=int(image[1]),
            image_source=image[2],
            image=image[3],
            software_version=version[1],
        )
        if populated(image[4]):
            unit["image_format"] = image[4]
        if rows and rows[0].startswith("Compressed Primary Boot Code"):
            boot = _boot(take(rows, "Compressed Primary Boot Code" + _BOOT))
            if rows and rows[0].startswith("Compiled on "):
                boot["compiled_on"] = take(rows, r"Compiled on (.+)")[1]
            unit["compressed_primary_boot_code"] = boot
        insert(units, header[1], unit, header[0])
    if not units:
        raise ValueError(f"Missing unit software: {rows[:1]}")
    return units


def _slot(header: re.Match[str], rows: list[str]) -> Slot:
    entry: dict = {"module": header[3]}
    for row in rows:
        if match := re.fullmatch(r"Serial\s+#:\s*(.+)", row):
            if populated(match[1]):
                insert(entry, "serial_number", match[1], row)
        elif match := re.fullmatch(r"License: (.+?)\s+\(LID: (.+)\)", row):
            for key, value in fields(row, "license license_id", match.groups()).items():
                insert(entry, key, value, row)
        elif match := re.fullmatch(r"(Software Package|Current License): (.+)", row):
            if populated(match[2]):
                insert(entry, match[1].lower().replace(" ", "_"), match[2], row)
        else:
            component = match_row(
                r"P-(ENGINE|ASIC)\s+(\d+): type (\S+), rev (\S+)(?:\s+Chip (.+))?", row
            )
            key = "p_engines" if component[1] == "ENGINE" else "p_asics"
            details = fields(row, "type revision chip", component.groups()[2:])
            insert(entry.setdefault(key, {}), component[2], details, row)
    return cast(Slot, entry)


def _hardware(rows: list[str], units: dict[str, Unit]) -> None:
    inventory = []
    while rows and not re.fullmatch(_CPU, rows[0]):
        row = rows.pop(0)
        if not re.fullmatch("={3,}", row):
            inventory.append(row)
    if not inventory:
        return
    for header, body in blocks(inventory, _SLOT):
        if header[1] not in units:
            raise ValueError(f"Unknown unit: {header[0]}")
        slots = units[header[1]].setdefault("slots", {})
        insert(slots, header[2], _slot(header, body), header[0])


_MEMORY = {
    "KB flash memory": "flash_memory_kb",
    "KB boot flash memory": "boot_flash_memory_kb",
    "MB code flash memory": "code_flash_memory_mb",
    "MB DRAM": "dram_mb",
}


def _optional(entry: dict, key: str, value: str, row: str) -> None:
    if populated(value):
        insert(entry, key, value, row)


def _system(result: ShowVersionResult, rows: list[str]) -> None:
    for row in rows:
        if uptime := re.fullmatch(r"STACKID (\d+)\s+system uptime is (.+)", row):
            if uptime[1] not in result["units"]:
                raise ValueError(f"Unknown unit: {row}")
            _optional(cast(dict, result["units"][uptime[1]]), "uptime", uptime[2], row)
        elif start := re.fullmatch(r"The system started at (.+)", row):
            _optional(cast(dict, result), "system_started_at", start[1], row)
        elif reason := re.fullmatch(r"The system : started=(.+)", row):
            _optional(cast(dict, result), "started", reason[1], row)
        elif role := re.fullmatch(r"My stack unit ID = (\d+), bootup role = (.+)", row):
            insert(cast(dict, result), "stack_unit_id", int(role[1]), row)
            _optional(cast(dict, result), "bootup_role", role[2], row)
        elif memory := re.fullmatch(r"(\S+) (.+)", row):
            if memory[2] not in _MEMORY:
                raise ValueError(f"Unexpected memory row: {row}")
            if populated(memory[1]):
                insert(
                    cast(dict, result), _MEMORY[memory[2]], number(memory[1], row), row
                )
        else:
            raise ValueError(f"Unexpected system row: {row}")


@register(OS.RUCKUS_FASTIRON, "show version")
class ShowVersionParser(BaseParser[ShowVersionResult, "ShowVersionResultWithNulls"]):
    """Parse 'show version'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowVersionResult:
        """Parse the output of 'show version'."""
        rows = lines(output, cls.command)
        if rows[0] == "show version":
            rows.pop(0)
        copyright_line = take(rows, r"Copyright .+")
        units = _software(rows)
        boot = None
        if rows and rows[0].startswith("Boot-Monitor"):
            boot = _boot(take(rows, "Boot-Monitor Image" + _BOOT))
        hardware = take(rows, r"HW: (.+)")
        _hardware(rows, units)
        processor = take(rows, _CPU)
        result = ShowVersionResult(
            copyright=copyright_line[0],
            units=units,
            hardware=hardware[1],
            processor_mhz=int(processor[1]),
            processor=processor[2],
            architecture=processor[3],
            bus_mhz=int(processor[4]),
        )
        if boot:
            result["boot_monitor"] = boot
        _system(result, rows)
        return result
