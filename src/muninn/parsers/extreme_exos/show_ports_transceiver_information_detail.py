"""Parse Extreme EXOS 'show ports transceiver information detail' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import (
    PORT,
    PORT_LIST,
    fields,
    insert,
    lines,
    port,
    sections,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_ports_transceiver_information_detail import (
        ShowPortsTransceiverInformationDetailResultWithNulls,
    )

ChannelId = Annotated[str, SchemaDoc("Transceiver channel number.")]


class Measurement(TypedDict, total=False):
    """Reading and thresholds in the units of the enclosing field."""

    value: float
    status: str
    low_warn_threshold: float
    high_warn_threshold: float
    low_alarm_threshold: float
    high_alarm_threshold: float
    ddm: str
    ddm_last_gasp: str


class Channel(TypedDict, total=False):
    """Optical measurements for a port or one of its channels."""

    tx_power_dbm: Measurement
    rx_power_dbm: Measurement
    tx_bias_current_ma: Measurement


class Transceiver(Channel, total=False):
    """Module details and diagnostics, or the printed status message."""

    status: str
    media_type: str
    sku: str
    vendor_name: str
    vendor_date: str
    vendor_revision: str
    part_number: str
    serial_number: str
    power_up_counter: int
    wavelength_nm: int
    attenuation_db: int
    temp_celsius: Measurement
    voltage_aux_1_vcc_volts: Measurement
    channels: dict[ChannelId, Channel]


class ShowPortsTransceiverInformationDetailResult(TypedDict):
    """Transceiver information by port."""

    ports: dict[InterfaceName, Transceiver]


_LABELS = {
    "Media Type": "media_type",
    "SKU": "sku",
    "Vendor Name": "vendor_name",
    "Vendor Date": "vendor_date",
    "Vendor Revision": "vendor_revision",
    "Part Number": "part_number",
    "Serial Number": "serial_number",
    "Power Up Counter": "power_up_counter",
}
_SENSORS = {
    "Temp (Celsius)": "temp_celsius",
    "Voltage AUX-1/Vcc (Volts)": "voltage_aux_1_vcc_volts",
    "Tx Power (dBm)": "tx_power_dbm",
    "Rx Power (dBm)": "rx_power_dbm",
    "Tx Bias Current (mA)": "tx_bias_current_ma",
}
_READING = re.compile(r"(.+?)\s*:\s+(\S+)\s+Status\s*:\s+(.+)")
_THRESHOLDS = re.compile(
    r"Low (Warn|Alarm) Threshold\s*:\s+(\S+)\s+High \1 Threshold\s*:\s+(\S+)"
)
_DDM = re.compile(r"(Tx|Rx) DDM\s*:\s+(\S+)\s+\1 DDM Last Gasp\s*:\s+(.+)")


def _reading(result: dict[str, object], key: str, value: str, row: str) -> None:
    if populated(value) and value != "-inf":
        if not re.fullmatch(r"[+-]?\d+(?:\.\d+)?", value):
            raise ValueError(f"Invalid transceiver reading: {row}")
        insert(result, key, float(value), row)


def _measurement(match: re.Match[str], rows: list[str]) -> Measurement:
    result: dict[str, object] = {}
    _reading(result, "value", match[2], match[0])
    if populated(match[3]):
        result["status"] = match[3]
    while rows and (threshold := _THRESHOLDS.fullmatch(rows[0])):
        row = rows.pop(0)
        level = threshold[1].lower()
        _reading(result, f"low_{level}_threshold", threshold[2], row)
        _reading(result, f"high_{level}_threshold", threshold[3], row)
    if rows and (ddm := _DDM.fullmatch(rows[0])):
        if not match[1].startswith(ddm[1] + " Power"):
            raise ValueError(f"Misplaced DDM: {rows[0]}")
        result.update(fields(rows.pop(0), {"ddm": ddm[2], "ddm_last_gasp": ddm[3]}))
    return cast(Measurement, result)


def _identity(row: str) -> dict[str, str | int]:
    label, sep, value = row.partition(":")
    label, value = label.strip(), value.strip()
    if not sep:
        raise ValueError(f"Invalid transceiver field: {row}")
    if label in _LABELS:
        return fields(row, {_LABELS[label]: value}, numbers=("power_up_counter",))
    for name, unit in (("Wavelength", "nm"), ("Attenuation", "db")):
        if label == name:
            if not populated(value):
                return {}
            if match := re.fullmatch(rf"(\S+) {unit}", value):
                key = f"{name.lower()}_{unit}"
                return fields(row, {key: match[1]}, numbers=(key,))
    raise ValueError(f"Invalid transceiver field: {row}")


def _diagnostics(rows: list[str], *, channel: bool) -> dict[str, object]:
    result: dict[str, object] = {}
    seen: set[str] = set()
    while rows:
        row = rows.pop(0)
        if match := _READING.fullmatch(row):
            key = _SENSORS.get(match[1])
            if (
                not key
                or key in seen
                or (channel and not key.startswith(("tx_", "rx_")))
            ):
                raise ValueError(f"Invalid transceiver sensor: {row}")
            seen.add(key)
            if reading := _measurement(match, rows):
                result[key] = reading
        elif channel:
            raise ValueError(f"Invalid channel row: {row}")
        else:
            for field, value in _identity(row).items():
                insert(result, field, value, row)
    return result


def _transceiver(rows: list[str]) -> Transceiver:
    if re.fullmatch(r"(?:DDMI|Transceiver) is .+ on this port", rows[0]):
        if len(rows) > 1:
            raise ValueError(f"Unexpected line after transceiver status: {rows[1]}")
        return {"status": rows[0]}
    split = next(
        (i for i, row in enumerate(rows) if row.startswith("Channel ")), len(rows)
    )
    result = _diagnostics(rows[:split], channel=False)
    if split < len(rows):
        channels: dict[str, dict[str, object]] = {}
        for name, data in sections(rows[split:], r"Channel\s*:\s*(\d+)"):
            insert(channels, name, _diagnostics(data, channel=True), f"Channel: {name}")
        result["channels"] = channels
    if not result:
        raise ValueError(f"Missing transceiver information: {rows}")
    return cast(Transceiver, result)


@register(
    OS.EXTREME_EXOS,
    rf"show ports (?P<ports>{PORT_LIST}) transceiver information detail",
    doc_template="show ports <ports> transceiver information detail",
)
@register(OS.EXTREME_EXOS, "show ports transceiver information detail")
class ShowPortsTransceiverInformationDetailParser(
    BaseParser[
        ShowPortsTransceiverInformationDetailResult,
        "ShowPortsTransceiverInformationDetailResultWithNulls",
    ]
):
    """Parse 'show ports transceiver information detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.INVENTORY, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPortsTransceiverInformationDetailResult:
        """Parse the output of 'show ports transceiver information detail'."""
        rows = [row.strip() for row in lines(output) if not re.fullmatch("-+", row)]
        if len(rows) >= 3 and re.fullmatch("=+", rows[-3]):
            if not rows[-1].startswith("-inf - ") or not rows[-2].startswith("N/A  - "):
                raise ValueError(f"Invalid transceiver legend: {rows[-3:]}")
            rows = rows[:-3]
        groups = sections(rows, rf"Port\s*:\s*({PORT})")
        ports: dict[str, Transceiver] = {}
        for name, data in groups:
            insert(ports, port(name), _transceiver(data), f"Port: {name}")
        return {"ports": ports}
