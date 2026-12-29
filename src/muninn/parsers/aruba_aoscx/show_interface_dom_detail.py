"""Parse Aruba AOS-CX 'show interface dom detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.aruba_aoscx._aoscx_fields import (
    blocks,
    field_rows,
    fields,
    insert,
    interface,
    lines,
    measurement,
    split_at,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_aoscx.show_interface_dom_detail import (
        ShowInterfaceDomDetailResultWithNulls,
    )


ChannelId = Annotated[str, SchemaDoc("Optical channel number.")]


class Reading(TypedDict, total=False):
    """Reading and thresholds in the unit named by the parent field."""

    value: float
    high_alarm: str
    low_alarm: str
    high_warning: str
    low_warning: str
    high_alarm_threshold: float
    low_alarm_threshold: float
    high_warning_threshold: float
    low_warning_threshold: float


class Channel(TypedDict, total=False):
    """Optical channel readings."""

    tx_bias_ma: Reading
    rx_power_mw: Reading
    tx_power_mw: Reading


class Transceiver(Channel, total=False):
    """Module readings, with channel readings for multi-channel optics."""

    type: str
    temperature_c: Reading
    voltage_v: Reading
    channels: dict[ChannelId, Channel]
    dom_status: str


class ShowInterfaceDomDetailResult(TypedDict):
    """Digital optical monitoring details by interface."""

    interfaces: dict[InterfaceName, Transceiver]


_PORT = re.compile(r"Transceiver in (\S+)")
_CHANNEL = re.compile(r"Channel (\d+):")
_OPTICS = {
    "Tx Bias": ("tx_bias_ma", "mA"),
    "Rx Power": ("rx_power_mw", "mW"),
    "Tx Power": ("tx_power_mw", "mW"),
}
_SENSORS = {
    **_OPTICS,
    "Temperature": ("temperature_c", "C"),
    "Voltage": ("voltage_v", "V"),
}
_SUFFIXES = [
    "",
    *(
        f" {level} {kind}{threshold}"
        for level in ("high", "low")
        for kind in ("alarm", "warning")
        for threshold in ("", " threshold")
    ),
]


def _readings(
    rows: list[str], sensors: dict[str, tuple[str, str]]
) -> dict[str, Reading]:
    labels = {
        name + suffix: (name, suffix.strip().replace(" ", "_") or "value")
        for name in sensors
        for suffix in _SUFFIXES
    }
    values = field_rows(rows, {label: label for label in labels})
    readings: dict[str, dict[str, str | float]] = {}
    for label, value, row in values:
        name, key = labels[label]
        field, unit = sensors[name]
        if key == "value" or key.endswith("_threshold"):
            reading = measurement(value, unit, row)
            if reading is not None:
                readings.setdefault(field, {})[key] = reading
        else:
            readings.setdefault(field, {})[key] = value
    return cast(dict[str, Reading], readings)


def _transceiver(rows: list[str]) -> Transceiver:
    if not rows:
        raise ValueError("Missing transceiver details")
    optic = Transceiver()
    if rows[0].startswith("Type:"):
        optic = cast(Transceiver, fields(rows[:1], {"Type": "type"}))
        rows = rows[1:]
    if rows[:1] == ["% No DOM information available"]:
        if len(rows) > 1:
            raise ValueError(f"Unexpected DOM data: {rows[1]}")
        optic["dom_status"] = rows[0].removeprefix("% ")
        return optic
    common, channels = split_at(rows, _CHANNEL)
    optic.update(cast(Transceiver, _readings(common, _SENSORS)))
    if channels:
        optic["channels"] = {}
        for match, group in blocks(channels, _CHANNEL):
            channel = cast(Channel, _readings(group, _OPTICS))
            if not channel:
                raise ValueError(f"Missing channel readings: {match[0]}")
            insert(optic["channels"], match[1], channel, match[0])
    return optic


@register(OS.ARUBA_AOSCX, "show interface dom detail")
class ShowInterfaceDomDetailParser(
    BaseParser[ShowInterfaceDomDetailResult, "ShowInterfaceDomDetailResultWithNulls"]
):
    """Parse 'show interface dom detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceDomDetailResult:
        """Read module sensors and any per-channel measurements."""
        result = ShowInterfaceDomDetailResult(interfaces={})
        for match, group in blocks(lines(output, cls.command), _PORT):
            insert(
                result["interfaces"], interface(match[1]), _transceiver(group), match[0]
            )
        return result
