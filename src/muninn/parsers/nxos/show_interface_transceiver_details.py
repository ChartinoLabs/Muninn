"""Parse 'show interface transceiver' and its details form on NX-OS and ACI."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.exceptions import EmptyOutputError
from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_interface_transceiver_details import (
        ShowInterfaceTransceiverDetailsResultWithNulls,
    )

Medium = Annotated[str, SchemaDoc("Fiber or cable type, such as `50/125um OM3 fiber`.")]
LaneNumber = Annotated[str, SchemaDoc("Lane number.")]


class DiagnosticReading(TypedDict):
    """One measurement with its thresholds."""

    current: NotRequired[float]
    status: NotRequired[
        Annotated[
            str,
            SchemaDoc(
                "Alarm or warning marked next to the reading, such as `low-alarm`."
            ),
        ]
    ]
    alarm_high: NotRequired[float]
    alarm_low: NotRequired[float]
    warning_high: NotRequired[float]
    warning_low: NotRequired[float]


class Diagnostics(TypedDict):
    """Measurements of a transceiver or of one lane."""

    calibration: NotRequired[str]
    temperature: NotRequired[DiagnosticReading]
    voltage: NotRequired[DiagnosticReading]
    current: NotRequired[DiagnosticReading]
    tx_power: NotRequired[DiagnosticReading]
    rx_power: NotRequired[DiagnosticReading]
    transmit_fault_count: NotRequired[int]


class Lane(Diagnostics):
    """Measurements of one lane."""

    description: NotRequired[str]


class TransceiverDetailEntry(Diagnostics):
    """One installed transceiver."""

    type: NotRequired[str]
    name: NotRequired[str]
    part_number: NotRequired[str]
    revision: NotRequired[str]
    serial_number: NotRequired[str]
    nominal_bitrate_mbps: NotRequired[int]
    nominal_bitrate_per_channel: NotRequired[bool]
    min_speed_mbps: NotRequired[int]
    max_speed_mbps: NotRequired[int]
    link_lengths: NotRequired[dict[Medium, str]]
    cable_type: NotRequired[str]
    cable_length: NotRequired[str]
    cable_attenuation: NotRequired[str]
    cisco_id: NotRequired[str]
    cisco_extended_id: NotRequired[str]
    cisco_part_number: NotRequired[str]
    cisco_product_id: NotRequired[str]
    cisco_version_id: NotRequired[str]
    cisco_vendor_id: NotRequired[str]
    firmware_version: NotRequired[str]
    nominal_wavelength_nm: NotRequired[float]
    wavelength_tolerance_nm: NotRequired[float]
    lane_count: NotRequired[int]
    host_lane_count: NotRequired[int]
    media_lane_count: NotRequired[int]
    max_module_temperature_c: NotRequired[float]
    min_module_temperature_c: NotRequired[float]
    min_operational_voltage_v: NotRequired[float]
    vendor_oui: NotRequired[str]
    date_code: NotRequired[str]
    clei_code: NotRequired[str]
    power_class: NotRequired[str]
    max_power_w: NotRequired[float]
    near_end_lanes_used: NotRequired[str]
    far_end_lane_code: NotRequired[str]
    media_interface: NotRequired[str]
    advertising_code: NotRequired[str]
    host_electrical_interface_code: NotRequired[str]
    media_interface_advertising_code: NotRequired[str]
    cmis_version: NotRequired[str]
    fc_transmitter_type: NotRequired[str]
    fc_link_length: NotRequired[str]
    transmission_medium: NotRequired[str]
    fault_status: NotRequired[str]
    diagnostic_monitoring_type: NotRequired[str]
    dom: NotRequired[
        Annotated[str, SchemaDoc("Digital optical monitoring state as printed.")]
    ]
    lanes: NotRequired[dict[LaneNumber, Lane]]


class ShowInterfaceTransceiverDetailsResult(TypedDict):
    """Installed transceivers by interface."""

    interfaces: dict[InterfaceName, TransceiverDetailEntry]


_PORT = r"(?:eth(?:ernet)?|mgmt|fc)\d\S*"
_INTERFACE = re.compile(
    rf"(?P<port>{_PORT})(?:\s+(?:sfp|transceiver) is (?P<state>.+))?", re.I
)
_PRESENCE = re.compile(r"(?:sfp|transceiver) is (?P<state>.+)", re.I)
_LANE = re.compile(r"Lane Number\s*:\s*(?P<lane>\d+)\s*(?P<description>.*)", re.I)
_CALIBRATION = re.compile(r"Diagnostics Information\s+\((?P<calibration>[^)]+)\)")
_FAULTS = re.compile(r"(?:Transmit|Tx) Fault count\s*[=:]\s*(?P<count>\d+)", re.I)
_LINK_LENGTH = re.compile(
    r"Link length (?:supported for )?(?P<medium>.+?) is (?P<length>.+)", re.I
)
_VALUE = r"(-?\d[\d.]*|N/A)(?:\s+(?:C|V|mA|dBm))?"
_READING = re.compile(
    r"(?:Optical )?(?P<metric>Temperature|Voltage|Current|Tx Power|Rx Power)"
    rf"\s+(?::\s+)?{_VALUE}(?:\s+(?P<mark>\+\+?|--?))?"
    rf"(?:\s+{_VALUE}\s+{_VALUE}\s+{_VALUE}\s+{_VALUE})?"
)
# The legend printed below the readings.
_MARKS = {
    "++": "high-alarm",
    "+": "high-warning",
    "--": "low-alarm",
    "-": "low-warning",
}
_THRESHOLDS = ("alarm_high", "alarm_low", "warning_high", "warning_low")
_SPEEDS = re.compile(
    r"Supported speeds are - Min speed: (?P<min>\d+) Mb/s, Max speed: (?P<max>\d+) Mb/s"
)
_MONITORING = re.compile(
    r"(?P<status>.+), diagnostic monitoring type is (?P<monitoring>\S+)"
)
_FC_LINK_LENGTH = re.compile(r"FC Transmitter supports (?P<length>.+) link length")
_LABEL = re.compile(
    r"(?P<label>.+?)\s+(?:is|used|for 8 lanes|of lanes)(?:\s+(?P<value>.*))?"
)
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")

_TEXT = {
    "type": "type",
    "name": "name",
    "part number": "part_number",
    "manufacturer's part number": "part_number",
    "revision": "revision",
    "serial number": "serial_number",
    "cable type": "cable_type",
    "cable length": "cable_length",
    "cable attenuation": "cable_attenuation",
    "cisco id": "cisco_id",
    "cisco extended id number": "cisco_extended_id",
    "cisco extended id": "cisco_extended_id",
    "cisco part number": "cisco_part_number",
    "cisco product id": "cisco_product_id",
    "cisco version id": "cisco_version_id",
    "cisco vendor id": "cisco_vendor_id",
    "firmware version": "firmware_version",
    "vendor oui": "vendor_oui",
    "date code": "date_code",
    "clei code": "clei_code",
    "power class": "power_class",
    "near-end lanes": "near_end_lanes_used",
    "far-end lane code": "far_end_lane_code",
    "media interface": "media_interface",
    "advertising code": "advertising_code",
    "host electrical interface code": "host_electrical_interface_code",
    "media interface advertising code": "media_interface_advertising_code",
    "cmis version": "cmis_version",
    "fc transmitter type": "fc_transmitter_type",
    "transmission medium": "transmission_medium",
    "dom": "dom",
}
_INTEGERS = {
    "nominal bitrate": "nominal_bitrate_mbps",
    "nominal bit rate": "nominal_bitrate_mbps",
    "number": "lane_count",
    "host lane count": "host_lane_count",
    "media lane count": "media_lane_count",
}
_DECIMALS = {
    "nominal transmitter wavelength": "nominal_wavelength_nm",
    "wavelength tolerance": "wavelength_tolerance_nm",
    "max module temperature": "max_module_temperature_c",
    "min module temperature": "min_module_temperature_c",
    "min operational voltage": "min_operational_voltage_v",
    "max power": "max_power_w",
}


def _add_reading(target: Diagnostics, row: re.Match[str]) -> None:
    metric = row["metric"].lower().replace(" ", "_")
    _, value, mark, *thresholds = row.groups()
    numbers = zip(("current", *_THRESHOLDS), (value, *thresholds), strict=True)
    reading = cast(
        "DiagnosticReading",
        {name: float(text) for name, text in numbers if text and text != "N/A"},
    )
    if mark:
        reading["status"] = _MARKS[mark]
    if reading:
        cast("dict[str, Any]", target)[metric] = reading


def _add_diagnostic(target: Diagnostics, line: str) -> bool:
    if row := _READING.fullmatch(line):
        _add_reading(target, row)
    elif match := _CALIBRATION.search(line):
        target["calibration"] = match["calibration"]
    elif match := _FAULTS.fullmatch(line):
        target["transmit_fault_count"] = int(match["count"])
    else:
        return False
    return True


def _add_special(entry: TransceiverDetailEntry, line: str) -> bool:
    """Read the identification lines that hold more than a label and a value."""
    if match := _LINK_LENGTH.fullmatch(line):
        entry.setdefault("link_lengths", {})[match["medium"]] = match["length"]
    elif match := _SPEEDS.fullmatch(line):
        entry["min_speed_mbps"] = int(match["min"])
        entry["max_speed_mbps"] = int(match["max"])
    elif match := _MONITORING.fullmatch(line):
        entry["fault_status"] = match["status"]
        entry["diagnostic_monitoring_type"] = match["monitoring"]
    elif match := _FC_LINK_LENGTH.fullmatch(line):
        entry["fc_link_length"] = match["length"]
    else:
        return False
    return True


def _add_identification(entry: TransceiverDetailEntry, line: str) -> None:
    match = _LABEL.fullmatch(line)
    if not match:
        return
    fields = cast("dict[str, Any]", entry)
    label = match["label"].lower()
    # An unknown name is printed as "--", on ACI followed by the number.
    value = re.sub(r"^--\s*", "", (match["value"] or "").strip())
    if not value or value == "none":
        return
    if label in _TEXT:
        fields[_TEXT[label]] = value
    elif number := re.match(r"-?\d+(?:\.\d+)?", value):
        if label in _INTEGERS:
            fields[_INTEGERS[label]] = int(float(number[0]))
        elif label in _DECIMALS:
            fields[_DECIMALS[label]] = float(number[0])
        if value.endswith("per channel"):
            entry["nominal_bitrate_per_channel"] = True


def _parse_block(lines: list[str]) -> TransceiverDetailEntry:
    """Parse the lines below one installed transceiver's presence line."""
    entry = TransceiverDetailEntry()
    target: Diagnostics = entry
    for line in lines:
        if lane := _LANE.fullmatch(line):
            target = entry.setdefault("lanes", {}).setdefault(lane["lane"], Lane())
            if lane["description"]:
                target["description"] = lane["description"]
        elif line == "DOM is not supported":
            entry["dom"] = "not supported"
        elif not _add_diagnostic(target, line) and not _add_special(entry, line):
            _add_identification(entry, line)
    return entry


def _parse_interfaces(output: str) -> dict[str, TransceiverDetailEntry]:
    blocks: dict[str, list[str]] = {}
    name = ""
    block: list[str] | None = None
    for raw_line in output.splitlines():
        line = _CONTROL_CHARACTERS.sub("", raw_line).strip()
        if header := _INTERFACE.fullmatch(line):
            name = canonical_interface_name(header["port"], os=OS.CISCO_NXOS)
            block = None
        presence = header or _PRESENCE.fullmatch(line)
        if presence:
            if name and (presence["state"] or "").lower() == "present":
                if name in blocks:
                    msg = f"Duplicate transceiver interface: {name}"
                    raise ValueError(msg)
                block = blocks[name] = []
        elif block is not None:
            block.append(line)
    return {name: _parse_block(lines) for name, lines in blocks.items()}


@register(OS.CISCO_ACI, "show interface transceiver")
@register(OS.CISCO_ACI, "show interface transceiver details")
@register(
    OS.CISCO_ACI,
    rf"show interface (?P<interface>{INTERFACE_ARGUMENT}) transceiver(?: details)?",
    doc_template="show interface <interface> transceiver [details]",
)
@register(OS.CISCO_NXOS, "show interface transceiver")
@register(OS.CISCO_NXOS, "show interface transceiver details")
@register(
    OS.CISCO_NXOS,
    rf"show interface (?P<interface>{INTERFACE_ARGUMENT}) transceiver(?: details)?",
    doc_template="show interface <interface> transceiver [details]",
)
class ShowInterfaceTransceiverDetailsParser(
    BaseParser[
        ShowInterfaceTransceiverDetailsResult,
        "ShowInterfaceTransceiverDetailsResultWithNulls",
    ],
):
    """Parser for 'show interface transceiver' and its details form.

    Ports without a transceiver are left out.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceTransceiverDetailsResult:
        """Parse the installed transceivers.

        Raises:
            EmptyOutputError: If every port is printed without a transceiver.
            ValueError: If no port is found or an interface repeats.
        """
        interfaces = _parse_interfaces(output)
        if not interfaces:
            if re.search(r"^\s*transceiver is not \w+", output, re.M):
                raise EmptyOutputError(cls.os.value.name, cls.command)
            msg = "No transceiver entries found in output"
            raise ValueError(msg)
        return ShowInterfaceTransceiverDetailsResult(interfaces=interfaces)
