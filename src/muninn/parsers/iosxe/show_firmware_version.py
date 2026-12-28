"""Parse IOS-XE show firmware version output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching import columns, reported
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_firmware_version import (
        ShowFirmwareVersionResultWithNulls,
    )


Slot = Annotated[str, SchemaDoc("Slot, fan tray, or power supply identifier.")]
DeviceName = Annotated[str, SchemaDoc("Device name or model.")]
Component = Annotated[str, SchemaDoc("Firmware component name.")]


class Versions(TypedDict, total=False):
    """Current firmware and comparison with the bundled version."""

    current: str
    bundled: str
    mismatch: str


class Firmware(Versions, total=False):
    """Firmware for a slot entry or a component without a slot."""

    firmware_versions: list[str]
    components: dict[Component, Versions]
    power_supply_versions: dict[Component, str]


class ShowFirmwareVersionResult(TypedDict, total=False):
    """Firmware by slot and name, with separate entries for unslotted items."""

    slots: dict[Slot, dict[DeviceName, Firmware]]
    unassigned: dict[DeviceName, Firmware]
    no_line_card: bool


_COMPARISON = "Slot Device Name / Model Firmware Version Firmware Version Mismatch"
_SINGLE = "Slot Device Name / Model Firmware Version"
_SUPPLY = re.compile(r"Power Supply \(([^)]+)\)\s{2,}\(([^)]+)\)")


def _versions(fields: list[str], line: str) -> Versions:
    if len(fields) != 3 or any(len(item.split()) > 1 for item in fields):
        raise ValueError(f"Invalid firmware comparison: {line}")
    current, bundled, mismatch = fields
    versions = Versions()
    if reported(current):
        versions["current"] = current
    if reported(bundled):
        versions["bundled"] = bundled
    if reported(mismatch):
        versions["mismatch"] = mismatch
    return versions


def _single(entries: dict[str, Firmware], data: str, line: str, start: int) -> None:
    if supply := _SUPPLY.fullmatch(data):
        names, values = (part.split(", ") for part in supply.groups())
        if len(names) != len(values) or len(set(names)) != len(names):
            raise ValueError(f"Invalid supply firmware: {line}")
        versions = {k: v for k, v in zip(names, values, strict=True) if reported(v)}
        add(entries, "Power Supply", Firmware(power_supply_versions=versions), line)
        return
    fields = re.split(r"\s{2,}", data)
    if len(fields) != 2 and len(line) > start and line[start - 1].isspace():
        fields = [line[line.index(data) : start].strip(), line[start:].strip()]
    if len(fields) != 2 or not all(fields):
        raise ValueError(f"Invalid firmware: {line}")
    name, version = fields
    if name in entries and not reported(version):
        raise ValueError(f"Duplicate firmware: {line}")
    entry = entries.setdefault(name, Firmware())
    if reported(version):
        versions_list = entry.setdefault("firmware_versions", [])
        if version in versions_list:
            raise ValueError(f"Duplicate firmware: {line}")
        versions_list.append(version)


def _cells(line: str, data: str, starts: tuple[int, ...]) -> tuple[str, list[str]]:
    """Use the header to keep blank comparison cells in their printed positions."""
    name, *values = re.split(r"\s{2,}", data)
    if len(values) == 3:
        return name, values
    if len(line) > starts[0] and line[starts[0] - 1].isspace():
        name = line[line.index(data) : starts[0]].strip()
        if name:
            return name, columns(" " * starts[0] + line[starts[0] :], starts)
    if len(values) == 2 and " " in name and len(line) > starts[-1]:
        name, current = name.rsplit(None, 1)
        return name, [current, *values]
    return name, values


def _comparison(
    entries: dict[str, Firmware],
    data: str,
    line: str,
    lines: Lines,
    starts: tuple[int, ...],
) -> None:
    name, fields = _cells(line, data, starts)
    if fields:
        entry = Firmware(**_versions(fields, line))
    else:
        components: dict[str, Versions] = {}
        # Component rows start beyond the empty slot column.
        while re.match(r"\s{6,}\S", lines.next_line):
            child = lines.rows.popleft()
            component, values = _cells(child, child.strip(), starts)
            add(components, component, _versions(values, child), child)
        if not components:
            raise ValueError(f"Missing firmware components: {line}")
        entry = Firmware(components=components)
    add(entries, name, entry, line)


def _table(lines: Lines, result: ShowFirmwareVersionResult) -> None:
    raw = lines.expect(r".+")[0]
    header = " ".join(raw.split())
    starts = tuple(m.start() for m in re.finditer(r"Firmware\s+Version|Mismatch", raw))
    if header not in (_COMPARISON, _SINGLE):
        raise ValueError(f"Unexpected firmware heading: {header}")
    lines.expect(r"[- ]+")
    while lines.rows and not lines.next_line.lstrip().startswith("Slot "):
        line = lines.rows.popleft()
        if re.fullmatch(r"N/A\s+No Line Card(?:\s+N/A){3}", line.strip()):
            if "no_line_card" in result:
                raise ValueError(f"Repeated line card status: {line}")
            result["no_line_card"] = True
            continue
        row = re.fullmatch(r"([A-Za-z]*\d+|--?|N/A)\s+(.+)", line.strip())
        if not row:
            raise ValueError(f"Invalid slot: {line}")
        slot, data = row.groups()
        if reported(slot):
            entries = result.setdefault("slots", {}).setdefault(slot, {})
        else:
            entries = result.setdefault("unassigned", {})
        if header == _COMPARISON:
            _comparison(entries, data, line, lines, starts)
        else:
            _single(entries, data, line, starts[0])


@register(
    OS.CISCO_IOSXE,
    r"show firmware version switch (?P<switch>\d+) (?P<component>all|fantray)",
    doc_template="show firmware version switch <switch> <component>",
)
@register(OS.CISCO_IOSXE, "show firmware version all")
@register(OS.CISCO_IOSXE, "show firmware version fantray")
class ShowFirmwareVersionParser(
    BaseParser[ShowFirmwareVersionResult, "ShowFirmwareVersionResultWithNulls"]
):
    """Parse show firmware version output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFirmwareVersionResult:
        """Extract the reported values."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        lines.take(r"\s*Current\s+Bundled")
        result = ShowFirmwareVersionResult()
        while lines.rows:
            _table(lines, result)
        if not result:
            raise ValueError("Missing firmware entries")
        return result
