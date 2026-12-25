"""Parse IOS-XE show macro auto device output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import CELL, PLACEHOLDER, Lines, has_value
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_macro_auto_device import (
        ShowMacroAutoDeviceResultWithNulls,
    )

DeviceName = Annotated[str, SchemaDoc("Auto Smartports device name.")]
ParameterName = Annotated[str, SchemaDoc("Macro parameter name.")]


class MacroDevice(TypedDict):
    """Auto Smartports macros and parameter assignments."""

    default_macro: NotRequired[str]
    current_macro: NotRequired[str]
    configurable_parameters: NotRequired[list[str]]
    default_parameters: NotRequired[dict[ParameterName, str]]
    current_parameters: NotRequired[dict[ParameterName, str]]


class ShowMacroAutoDeviceResult(TypedDict):
    """Macro settings by device name."""

    devices: dict[DeviceName, MacroDevice]


def _parameters(lines: Lines, label: str) -> dict[str, str]:
    row = lines.next_line
    assignments = lines.value(rf"{label} Parameters:\s*(.*)")
    if not assignments:
        return {}
    parameters: dict[str, str] = {}
    seen: set[str] = set()
    while assignments:
        assignment = re.match(
            rf"([^=\s]+)=({PLACEHOLDER}|[^=\s]*)(?:\s+|$)", assignments
        )
        if not assignment:
            raise ValueError(f"Invalid parameter assignment: {row}")
        name, value = assignment.groups()
        if name in seen:
            raise ValueError(f"Duplicate parameter: {row}")
        seen.add(name)
        if has_value(value):
            parameters[name] = value
        assignments = assignments[assignment.end() :]
    return parameters


def _device(lines: Lines) -> MacroDevice:
    entry = MacroDevice()
    before = len(lines.rows)
    if default := lines.value(r"Default Macro:\s*(.*)"):
        entry["default_macro"] = default
    if current := lines.value(r"Current Macro:\s*(.*)"):
        entry["current_macro"] = current
    if names := lines.value(r"Configurable Parameters:\s*(.*)"):
        reported = [name for name in CELL.findall(names) if has_value(name)]
        if reported:
            entry["configurable_parameters"] = reported
    if parameters := _parameters(lines, "Defaults"):
        entry["default_parameters"] = parameters
    if parameters := _parameters(lines, "Current"):
        entry["current_parameters"] = parameters
    if len(lines.rows) == before:
        raise ValueError(f"Missing macro settings: {lines.next_line}")
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show macro auto device (?P<device_name>[^\s|]+)",
    doc_template="show macro auto device <device-name>",
)
@register(OS.CISCO_IOSXE, "show macro auto device")
class ShowMacroAutoDeviceParser(
    BaseParser[ShowMacroAutoDeviceResult, "ShowMacroAutoDeviceResultWithNulls"]
):
    """Parse one or more Auto Smartports device blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SWITCHING})

    @classmethod
    def parse(cls, output: str) -> ShowMacroAutoDeviceResult:
        """Read macro settings in the order printed by the CLI."""
        lines = Lines(output, r"show macro auto device(?: [^\s|]+)?")
        devices: dict[str, MacroDevice] = {}
        while lines.next_line:
            row = lines.expect(r"Device:\s*(\S+)")
            if row[1] in devices:
                raise ValueError(f"Duplicate device name: {row[0]}")
            devices[row[1]] = _device(lines)
        return {"devices": devices}
