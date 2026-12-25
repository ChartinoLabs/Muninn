"""Parse IOS-XE show hw-module subslot transceiver status output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching import reported
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_hw_module_subslot_transceiver_status import (
        ShowHwModuleSubslotTransceiverStatusResultWithNulls,
    )


LaneNumber = Annotated[str, SchemaDoc("Network lane number including leading zeros.")]


class Lane(TypedDict, total=False):
    """Power and current readings for one network lane."""

    tx_power_dbm: float
    tx_power_mw: float
    rx_power_dbm: float
    rx_power_mw: float
    bias_current_ma: float


class ShowHwModuleSubslotTransceiverStatusResult(TypedDict):
    """Transceiver location, state, and optical readings."""

    slot: str
    subslot: str
    port: str
    status: NotRequired[str]
    tx_supply_voltage_volts: NotRequired[float]
    tx_power_mw: NotRequired[float]
    rx_optical_power_mw: NotRequired[float]
    lanes: NotRequired[dict[LaneNumber, Lane]]
    module_temperature_celsius: NotRequired[float]
    tx_supply_voltage_mv: NotRequired[float]
    tx_bias_current_ua: NotRequired[float]
    tx_power_dbm: NotRequired[float]
    rx_optical_power_dbm: NotRequired[float]


_READINGS = {
    "Module temperature": {"C": "module_temperature_celsius"},
    "Transceiver Tx supply voltage": {
        "mVolts": "tx_supply_voltage_mv",
        "Volts": "tx_supply_voltage_volts",
    },
    "Transceiver Tx bias current": {"uAmps": "tx_bias_current_ua"},
    "Transceiver Tx power": {"dBm": "tx_power_dbm", "mW": "tx_power_mw"},
    "Transceiver Rx optical power": {
        "dBm": "rx_optical_power_dbm",
        "mW": "rx_optical_power_mw",
    },
    "Tx power": {"dBm": "tx_power_dbm", "mW": "tx_power_mw"},
    "Rx power": {"dBm": "rx_power_dbm", "mW": "rx_power_mw"},
    "Bias Current": {"mA": "bias_current_ma"},
}


def _reading(entry: dict, label: str, value: str, line: str) -> None:
    units = _READINGS[label]
    if not reported(value):
        return
    match = re.fullmatch(r"(\S+) (\S+)(?: \(\s*(\S+) mW\))?", value)
    if (
        not match
        or match[2] not in units
        or match[2] == "mW"
        or (match[3] and match[2] != "dBm")
    ):
        raise ValueError(f"Invalid measurement: {line}")
    for raw, unit in ((match[1], match[2]), (match[3], "mW")):
        if raw and reported(raw):
            if not re.fullmatch(r"[+-]?\d+(?:\.\d+)?", raw):
                raise ValueError(f"Invalid measurement: {line}")
            entry[units[unit]] = float(raw)


def _measurements(lines: Lines, result: dict) -> None:
    seen: set[tuple[str, str | None]] = set()
    for line in lines.rows:
        match = re.fullmatch(r"(.+?)(?: Network Lane\[(\d+)\])?\s*=\s*(.*)", line)
        if not match:
            raise ValueError(f"Invalid measurement: {line}")
        label, lane, value = match.groups()
        if (
            label not in _READINGS
            or bool(lane) == label.startswith(("Transceiver ", "Module "))
            or (label, lane) in seen
        ):
            raise ValueError(f"Invalid or duplicate measurement: {line}")
        seen.add((label, lane))
        entry = (
            result if not lane else result.setdefault("lanes", {}).setdefault(lane, {})
        )
        _reading(entry, label, value, line)


@register(
    OS.CISCO_IOSXE,
    r"show hw-module subslot (?P<subslot>\d+/\d+) "
    r"transceiver (?P<transceiver>\d+) status",
    doc_template="show hw-module subslot <subslot> transceiver <transceiver> status",
)
@register(
    OS.CISCO_IOSXE,
    r"show hw_module subslot (?P<subslot>\d+/\d+) "
    r"transceiver (?P<transceiver>\d+) status",
    doc_template="show hw_module subslot <subslot> transceiver <transceiver> status",
)
class ShowHwModuleSubslotTransceiverStatusParser(
    BaseParser[
        ShowHwModuleSubslotTransceiverStatusResult,
        "ShowHwModuleSubslotTransceiverStatusResultWithNulls",
    ]
):
    """Parse show hw-module subslot transceiver status on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowHwModuleSubslotTransceiverStatusResult:
        """Read measurements in their printed units."""
        lines = Lines("\n".join(cli_lines(output)))
        header = lines.expect(
            r"The Transceiver in slot (\d+) subslot (\d+) port (\d+) is (.+)\."
        )
        result: dict[str, object] = dict(
            slot=header[1], subslot=header[2], port=header[3]
        )
        if reported(header[4]):
            result["status"] = header[4]
        _measurements(lines, result)
        return cast(ShowHwModuleSubslotTransceiverStatusResult, result)
