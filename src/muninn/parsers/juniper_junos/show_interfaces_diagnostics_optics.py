"""Parse Junos 'show interfaces diagnostics optics <interface>' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._interface_tables import (
    blocks,
    insert,
    interface_name,
    lines_for,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, SensorName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_interfaces_diagnostics_optics import (
        ShowInterfacesDiagnosticsOpticsResultWithNulls,
    )


LaneNumber = Annotated[str, SchemaDoc("Optical lane number.")]
Condition = Annotated[str, SchemaDoc("Alarm or warning condition printed by Junos.")]


class Reading(TypedDict):
    """One sensor reading or threshold in all reported units."""

    temperature_c: NotRequired[int]
    temperature_f: NotRequired[int]
    voltage_v: NotRequired[float]
    current_ma: NotRequired[float]
    power_mw: NotRequired[float]
    power_dbm: NotRequired[float]


class Diagnostics(TypedDict):
    """Measurements and alarm states indexed by their CLI labels."""

    readings: NotRequired[dict[SensorName, Reading]]
    alarms: NotRequired[dict[Condition, str]]
    warnings: NotRequired[dict[Condition, str]]
    thresholds: NotRequired[dict[Condition, Reading]]


class OpticalInterface(Diagnostics):
    """Module diagnostics and any individual optical lanes."""

    lanes: NotRequired[dict[LaneNumber, Diagnostics]]


class ShowInterfacesDiagnosticsOpticsResult(TypedDict):
    """Optical diagnostics by physical interface."""

    interfaces: dict[InterfaceName, OpticalInterface]


_MEASUREMENTS = {
    "temperature": (
        r"(\S+) degrees C / (\S+) degrees F",
        ("temperature_c", "temperature_f"),
        int,
    ),
    "voltage": (r"(\S+) V", ("voltage_v",), float),
    "current": (r"(\S+) mA", ("current_ma",), float),
    "power": (r"(\S+) mW / (\S+) dBm", ("power_mw", "power_dbm"), float),
}


def _reading(sensor: str, value: str, line: str) -> Reading:
    kind = sensor.split()[-1]
    if kind not in _MEASUREMENTS:
        raise ValueError(f"Unknown optical measurement: {line}")
    pattern, fields, convert = _MEASUREMENTS[kind]
    if not (match := re.fullmatch(pattern, value)):
        raise ValueError(f"Invalid optical measurement: {line}")
    try:
        return cast(
            Reading,
            {
                key: convert(raw)
                for key, raw in zip(fields, match.groups(), strict=True)
                if populated(raw)
            },
        )
    except ValueError as exc:
        raise ValueError(f"Invalid optical measurement: {line}") from exc


def _diagnostic(entry: Diagnostics, line: str) -> None:
    match = re.fullmatch(r"(.+?)\s*:\s+(.+)", line)
    if not match:
        raise ValueError(f"Invalid diagnostic: {line}")
    label, value = match.groups()
    if not populated(value):
        if label.endswith((" alarm", " warning")) or label.split()[-1] in _MEASUREMENTS:
            return
        if re.fullmatch(r".+ (high|low) (alarm|warning) threshold", label):
            return
        raise ValueError(f"Unknown optical measurement: {line}")
    if label.endswith(" alarm"):
        insert(
            entry.setdefault("alarms", {}), label.removesuffix(" alarm"), value, line
        )
    elif label.endswith(" warning"):
        insert(
            entry.setdefault("warnings", {}),
            label.removesuffix(" warning"),
            value,
            line,
        )
    elif threshold := re.fullmatch(r"(.+) (high|low) (alarm|warning) threshold", label):
        reading = _reading(threshold[1], value, line)
        insert(
            entry.setdefault("thresholds", {}),
            label.removesuffix(" threshold"),
            reading,
            line,
        )
    else:
        insert(
            entry.setdefault("readings", {}), label, _reading(label, value, line), line
        )


@register(
    OS.JUNIPER_JUNOS,
    r"show interfaces diagnostics optics (?P<interface>[a-zA-Z][\w./:-]*)",
    doc_template="show interfaces diagnostics optics <interface>",
)
@register(OS.JUNIPER_JUNOS, "show interfaces diagnostics optics")
class ShowInterfacesDiagnosticsOpticsParser(
    BaseParser[
        ShowInterfacesDiagnosticsOpticsResult,
        "ShowInterfacesDiagnosticsOpticsResultWithNulls",
    ]
):
    """Read show interfaces diagnostics optics <interface> on Junos."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesDiagnosticsOpticsResult:
        """Keep lane readings separate from the module's diagnostics."""
        lines = lines_for(output, r"show interfaces diagnostics optics(?: \S+)?")
        interfaces: dict[str, OpticalInterface] = {}
        for block in blocks(lines, "Physical interface:"):
            header = re.fullmatch(r"Physical interface:\s+(\S+)", block[0])
            if not header or len(block) < 2:
                raise ValueError(f"Invalid optical interface: {block[0]}")
            module = OpticalInterface()
            insert(interfaces, interface_name(header[1]), module, block[0])
            current: Diagnostics = module
            for line in block[1:]:
                if lane := re.fullmatch(r"Lane\s+(\d+)", line):
                    current = Diagnostics()
                    insert(module.setdefault("lanes", {}), lane[1], current, line)
                else:
                    _diagnostic(current, line)
        if not interfaces:
            raise ValueError("No optical interfaces")
        return {"interfaces": interfaces}
