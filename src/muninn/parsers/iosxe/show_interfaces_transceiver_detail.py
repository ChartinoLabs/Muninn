"""Parse IOS-XE 'show interfaces transceiver detail' output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.parsers.iosxe._switching_ports import SELECTED_PORT
from muninn.patterns import INTERFACE_NAME, INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_interfaces_transceiver_detail import (
        ShowInterfacesTransceiverDetailResultWithNulls,
    )

ReadingField = Annotated[
    str,
    SchemaDoc(
        "Measured value or threshold with its unit, such as `high_alarm_celsius`."
    ),
]
LinkMode = Annotated[
    str, SchemaDoc("Optical mode from the link reach field, such as `SR`.")
]
Measurement = Annotated[str, SchemaDoc("Transceiver measurement name.")]
LaneNumber = Annotated[
    str, SchemaDoc("Lane number as printed, including leading zeros.")
]
IdpromField = Annotated[str, SchemaDoc("Field label in the transceiver IDPROM.")]
PageAddress = Annotated[str, SchemaDoc("IDPROM page address in hexadecimal.")]
PageOffset = Annotated[str, SchemaDoc("Three-digit byte offset within the page.")]


class LinkReach(TypedDict):
    """Distance and the encoded number printed beside it."""

    distance_m: int
    encoded_value: int


Reading = dict[ReadingField, float]
IdpromValue = str | int | float | dict[LinkMode, LinkReach]


class Transceiver(TypedDict):
    """Module readings and optional lane and IDPROM data."""

    module: NotRequired[dict[Measurement, Reading]]
    lanes: NotRequired[dict[LaneNumber, dict[Measurement, Reading]]]
    idprom: NotRequired[dict[IdpromField, IdpromValue]]
    pages: NotRequired[dict[PageAddress, dict[PageOffset, str]]]


_METRICS = {
    "Temperature": "temperature",
    "Voltage": "voltage",
    "Current": "current",
    "Transmit Power": "tx_power",
    "Receive Power": "rx_power",
}


def _add_reading(
    entry: Transceiver, metric: str, units: list[str], parts: list[str]
) -> None:
    key = _METRICS[metric]
    readings = entry.get("module")
    if metric in {"Current", "Transmit Power", "Receive Power"}:
        if len(parts) != 6 or not (is_placeholder(parts[0]) or parts[0].isdecimal()):
            msg = "Invalid transceiver lane row"
            raise ValueError(msg)
        lane, *parts = parts
        if not is_placeholder(lane):
            readings = entry.setdefault("lanes", {}).setdefault(lane, {})
    if readings is None:
        readings = entry.setdefault("module", {})
    if key in readings or len(parts) != 5:
        msg = f"Duplicate or malformed {metric} row"
        raise ValueError(msg)
    columns = ("value", "high_alarm", "high_warn", "low_warn", "low_alarm")
    readings[key] = {
        f"{column}_{unit}": float(value)
        for column, unit, value in zip(columns, units, parts, strict=True)
        if not is_placeholder(value)
    }


def _link_reach(value: str) -> dict[str, LinkReach]:
    modes: dict[str, LinkReach] = {}
    for line in value.splitlines():
        match = re.fullmatch(r"([^()]+)\((\d+)m\)\s+\((\d+)\)", line)
        if not match or match[1] in modes:
            msg = f"Invalid or duplicate link reach: {line}"
            raise ValueError(msg)
        modes[match[1]] = LinkReach(
            distance_m=int(match[2]), encoded_value=int(match[3])
        )
    return modes


def _idprom_values(fields: dict[str, str]) -> dict[str, IdpromValue]:
    result: dict[str, IdpromValue] = {}
    for label, value in fields.items():
        if value == "not specified" or is_placeholder(value):
            continue
        key = re.sub(r"[^a-z0-9]+", "_", label.lower().partition(" (")[0]).strip("_")
        if not key or key in result:
            msg = f"Invalid or duplicate IDPROM label: {label}"
            raise ValueError(msg)
        if key.startswith("link_reach_for_"):
            result[key] = _link_reach(value)
        elif key in {"nominal_laser_wavelength", "dwdm_wavelength_fraction"}:
            result[f"{key}_nm"] = float(value.removesuffix("nm."))
        elif key == "nominal_bitrate":
            rate, mbps = value.removesuffix(" Mbits/s)").rsplit(" (", 1)
            result["nominal_bitrate_class"] = rate
            result["nominal_bitrate_mbps"] = int(mbps)
        else:
            result[key] = value
    return result


def _start_page(pages: dict[str, dict[str, str]], line: str) -> dict[str, str]:
    match = re.fullmatch(r"SFP-Plus IDPROM Page (0x[\dA-F]+):", line)
    if not match or match[1] in pages:
        msg = f"Invalid or duplicate IDPROM page: {line}"
        raise ValueError(msg)
    pages[match[1]] = {}
    return pages[match[1]]


def _add_page_row(page: dict[str, str] | None, line: str) -> None:
    offset, _, data = line.partition(":")
    if (
        page is None
        or not re.fullmatch(r"\d{3}", offset)
        or offset in page
        or not re.fullmatch(r"[\da-fA-F]{2}(?: [\da-fA-F]{2})*", data.strip())
    ):
        msg = f"Invalid IDPROM page row: {line}"
        raise ValueError(msg)
    page[offset] = data.strip()


def _idprom_interface(line: str, interfaces: dict[str, Transceiver]) -> str:
    match = re.fullmatch(rf"IDPROM for transceiver ({INTERFACE_NAME}):", line)
    if not match:
        msg = f"Invalid IDPROM interface: {line}"
        raise ValueError(msg)
    name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
    if name in interfaces:
        msg = f"Duplicate IDPROM for {name}"
        raise ValueError(msg)
    return name


def _idprom(lines: Iterator[str]) -> Transceiver:
    """Read through the IDPROM section up to the measurement legend."""
    entry = Transceiver()
    fields: dict[str, str] = {}
    pages: dict[str, dict[str, str]] = {}
    page = None
    field = None
    indent = 0
    for raw in lines:
        line = raw.strip()
        if line.startswith("mA:"):
            break
        if line.startswith("SFP-Plus IDPROM Page "):
            page = _start_page(pages, line)
            field = None
        elif line.startswith("IDPROM for transceiver "):
            msg = f"Invalid IDPROM heading: {line}"
            raise ValueError(msg)
        elif re.match(r"\d{3}[:\s]", line):
            _add_page_row(page, line)
        elif raw.startswith("  ") and " =" in raw:
            label, _, value = line.partition("=")
            field = label.strip().removesuffix(":")
            if field in fields or not value.strip():
                msg = f"Invalid IDPROM field: {line}"
                raise ValueError(msg)
            indent = raw.index("=") + 2
            fields[field] = value.strip()
            page = None
        elif field and raw.startswith(" " * indent) and line:
            fields[field] += "\n" + line
    else:
        msg = "Missing measurement legend after IDPROM"
        raise ValueError(msg)
    if not fields or not pages:
        msg = "Missing IDPROM fields or pages"
        raise ValueError(msg)
    entry["idprom"] = _idprom_values(fields)
    entry["pages"] = pages
    return entry


class ShowInterfacesTransceiverDetailResult(TypedDict):
    """Parsed interfaces transceiver detail data."""

    interfaces: dict[InterfaceName, Transceiver]
    calibration: NotRequired[str]
    thresholds_calibrated: NotRequired[bool]


@register(
    OS.CISCO_IOSXE,
    rf"show interfaces (?P<interface>{SELECTED_PORT}) transceiver detail",
    doc_template="show interfaces <interface> transceiver detail",
)
@register(OS.CISCO_IOSXE, "show interfaces transceiver detail")
class ShowInterfacesTransceiverDetailParser(
    BaseParser[
        ShowInterfacesTransceiverDetailResult,
        "ShowInterfacesTransceiverDetailResultWithNulls",
    ]
):
    """Parse 'show interfaces transceiver detail'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfacesTransceiverDetailResult:
        """Extract interfaces transceiver detail data."""
        interfaces: dict[str, Transceiver] = {}
        result = ShowInterfacesTransceiverDetailResult(interfaces=interfaces)
        metric = units = None
        lines = iter(output.splitlines())
        for raw in lines:
            line = raw.strip()
            if line.startswith("IDPROM for transceiver "):
                name = _idprom_interface(line, interfaces)
                interfaces[name] = _idprom(lines)
            elif line == "Transceiver is internally calibrated.":
                result["calibration"] = "internal"
            elif line == "The threshold values are calibrated.":
                result["thresholds_calibrated"] = True
            elif line.count("Threshold") == 4:
                metric = line.partition("Threshold")[0].strip()
                units = None
            elif re.match(r"Port\s+(?:Lane\s+)?\(", line):
                units = [
                    "ma" if unit == "milliamperes" else unit.lower()
                    for unit in re.findall(r"\((\w+)\)", line)
                ]
            elif line and INTERFACE_NAME_RE.fullmatch(line.split()[0]):
                if metric not in _METRICS or not units:
                    msg = f"Missing measurement heading for {line}"
                    raise ValueError(msg)
                port, *parts = line.split()
                name = canonical_interface_name(port, os=OS.CISCO_IOSXE)
                _add_reading(
                    interfaces.setdefault(name, Transceiver()),
                    metric,
                    units,
                    parts,
                )
        if not interfaces:
            msg = "No transceiver details found"
            raise ValueError(msg)
        return result
