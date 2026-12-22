"""Parser for 'show interfaces transceiver' command on IOS and IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.ios.show_interface_transceiver import (
        ShowInterfaceTransceiverResultWithNulls,
    )

Measurement = Annotated[str, SchemaDoc("Transceiver measurement name.")]
LaneNumber = Annotated[
    str, SchemaDoc("Lane number as printed, including leading zeros.")
]
IdpromField = Annotated[str, SchemaDoc("Field label in the transceiver IDPROM.")]


class Reading(TypedDict):
    """A diagnostic measurement and its printed limits."""

    value: float
    unit: str
    minimum: NotRequired[float]
    maximum: NotRequired[float]
    power_mw: NotRequired[float]


class Diagnostics(TypedDict):
    """Module and per-lane readings preceding the summary table."""

    slot: int
    subslot: int
    port: int
    state: str
    module: NotRequired[dict[Measurement, Reading]]
    lanes: NotRequired[dict[LaneNumber, dict[Measurement, Reading]]]
    idprom: NotRequired[dict[IdpromField, str]]


class TransceiverEntry(TypedDict):
    """Schema for a single interface transceiver entry."""

    temperature: NotRequired[float]
    voltage: NotRequired[float]
    current: NotRequired[float]
    tx_power: NotRequired[float]
    rx_power: NotRequired[float]
    max_power_watts: NotRequired[float]
    calibration: NotRequired[str]
    diagnostics: NotRequired[Diagnostics]


class ShowInterfaceTransceiverResult(TypedDict):
    """Schema for 'show interfaces transceiver' parsed output."""

    interfaces: dict[InterfaceName, TransceiverEntry]


_NUMBER = r"[+-]?\d+(?:\.\d+)?"
# Data line pattern:
# "    Gi0/10       36.9       3.25     537.7      -4.5      -9.7"
# Also handles alarm/warning markers like ++ + - -- appended to values
_INTF_DATA_RE = re.compile(
    r"^\s*(\S+)"  # interface name
    r"\s+([\d.+-]+(?:\s*[-+]{1,2})?|N/?A)"  # temperature
    r"\s+([\d.+-]+(?:\s*[-+]{1,2})?|N/?A)"  # voltage
    r"\s+([\d.+-]+(?:\s*[-+]{1,2})?|N/?A)"  # current
    r"\s+([\d.+-]+(?:\s*[-+]{1,2})?|N/?A)"  # tx power
    r"\s+([\d.+-]+(?:\s*[-+]{1,2})?|N/?A)"  # rx power
    rf"(?:\s+({_NUMBER}) W)?\s*$"
)

# Header keywords that should not be parsed as interface names
_HEADER_KEYWORDS = frozenset({"port", "if", "if-id", "---------", "---"})


_LOCATION = re.compile(
    r"The Transceiver in slot (\d+) subslot (\d+) port (\d+) is (\w+)\."
)
_READING = re.compile(
    rf"({_NUMBER}) (C|Volts|dBm|mA)(?: \(({_NUMBER}) mW\))?"
    rf"(?:\s+\[Range:\s*({_NUMBER}) to\s+({_NUMBER}) \2\])?"
)
_LANE = re.compile(r"(Tx power|Rx power|Bias Current) Network Lane\[(\d+)\]")


def _reading(match: re.Match[str]) -> Reading:
    value, unit, mw, low, high = match.groups()
    result: Reading = {"value": float(value), "unit": unit}
    if mw:
        result["power_mw"] = float(mw)
    if low and high:
        result["minimum"] = float(low)
        result["maximum"] = float(high)
    return result


def _add_reading(result: Diagnostics, label: str, match: re.Match[str]) -> None:
    if lane := _LANE.fullmatch(label):
        readings = result.setdefault("lanes", {}).setdefault(lane[2], {})
        label = lane[1]
    else:
        readings = result.setdefault("module", {})
    readings[label] = _reading(match)


def _diagnostics(
    lines: list[str], location: re.Match[str], name: str
) -> Diagnostics | None:
    slot, subslot, port, state = location.groups()
    result: Diagnostics = {
        "slot": int(slot),
        "subslot": int(subslot),
        "port": int(port),
        "state": state,
    }
    # IDPROM and summary can use different prefixes for the same physical port.
    physical_port = re.compile(rf"[A-Za-z-]+{slot}/{subslot}/{port}")
    if not physical_port.fullmatch(name):
        return None
    in_idprom = False
    for line in lines:
        if line.startswith("IDPROM for transceiver "):
            port_name = line.removeprefix("IDPROM for transceiver ").removesuffix(":")
            if in_idprom or not physical_port.fullmatch(
                canonical_interface_name(port_name, os=OS.CISCO_IOS)
            ):
                return None
            result["idprom"] = {}
            in_idprom = True
            continue
        label, sep, raw = line.partition("=")
        if not sep or not label.strip() or not raw.strip():
            continue
        label = label.strip().removesuffix(":")
        raw = raw.partition("ITU Channel not available")[0].strip()
        if in_idprom:
            result["idprom"][label] = raw
        elif match := _READING.fullmatch(raw):
            _add_reading(result, label, match)
    return result


def _parse_value(raw: str) -> float | None:
    """Parse a numeric value, stripping alarm/warning markers.

    Args:
        raw: Raw value string from CLI output, possibly with +/- markers.

    Returns:
        Parsed float or None if the value is N/A.
    """
    stripped = raw.strip().rstrip("+-").strip()
    if stripped.upper() in ("N/A", "NA"):
        return None
    return float(stripped)


def _is_data_line(line: str) -> bool:
    """Return True if the line looks like a transceiver data row."""
    stripped = line.strip()
    if not stripped:
        return False
    first_token = stripped.split()[0].lower()
    if first_token in _HEADER_KEYWORDS:
        return False
    if stripped.startswith("-") and not stripped[0:2].replace("-", "").replace(".", ""):
        return False
    return True


# Mapping of regex group index to TransceiverEntry key name
_FIELD_MAP: tuple[tuple[int, str], ...] = (
    (2, "temperature"),
    (3, "voltage"),
    (4, "current"),
    (5, "tx_power"),
    (6, "rx_power"),
)


def _build_entry(m: re.Match[str]) -> TransceiverEntry:
    """Build a TransceiverEntry from a regex match, omitting N/A values."""
    entry: TransceiverEntry = {}
    _d = cast(dict[str, Any], entry)
    for group_idx, key in _FIELD_MAP:
        value = _parse_value(m.group(group_idx))
        if value is not None:
            _d[key] = value
    if m[7]:
        entry["max_power_watts"] = float(m[7])
    return entry


def _parse_line(line: str) -> tuple[str, TransceiverEntry] | None:
    """Parse a single data line into an interface name and entry.

    Returns:
        Tuple of (canonical_name, entry) or None if line is not data.
    """
    if not _is_data_line(line):
        return None

    m = _INTF_DATA_RE.match(line)
    if not m:
        return None

    raw_name = m.group(1)
    if raw_name.lower() in _HEADER_KEYWORDS:
        return None

    intf_name = canonical_interface_name(raw_name, os=OS.CISCO_IOS)
    return intf_name, _build_entry(m)


def _parse_preamble(lines: list[str], interfaces: dict[str, TransceiverEntry]) -> None:
    location = None
    start = 0
    for idx, line in enumerate(lines):
        if match := _LOCATION.fullmatch(line):
            location = match
            start = idx + 1
        elif line == "Transceiver is internally calibrated.":
            for name, entry in interfaces.items():
                entry["calibration"] = "internal"
                if location and (
                    data := _diagnostics(lines[start:idx], location, name)
                ):
                    entry["diagnostics"] = data
            location = None


@register(
    OS.CISCO_IOSXE,
    r"show interfaces(?: (?P<interface>[A-Za-z][A-Za-z-]* ?\d\S*))? transceiver",
    doc_template="show interfaces [<interface>] transceiver",
)
@register(OS.CISCO_IOS, "show interfaces transceiver")
class ShowInterfaceTransceiverParser(
    BaseParser[
        ShowInterfaceTransceiverResult, "ShowInterfaceTransceiverResultWithNulls"
    ],
):
    """Parser for 'show interfaces transceiver' on IOS and IOS-XE.

    Parses optical transceiver DOM readings including temperature,
    voltage, bias current, transmit power, and receive power per
    interface.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceTransceiverResult:
        """Parse 'show interfaces transceiver' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed transceiver data keyed by canonical interface name.

        Raises:
            ValueError: If no transceiver entries are found.
        """
        interfaces: dict[str, TransceiverEntry] = {}

        for line in output.splitlines():
            parsed = _parse_line(line)
            if parsed is not None:
                interfaces[parsed[0]] = parsed[1]

        if not interfaces:
            msg = "No transceiver entries found in output"
            raise ValueError(msg)

        _parse_preamble([line.strip() for line in output.splitlines()], interfaces)
        return ShowInterfaceTransceiverResult(interfaces=interfaces)
