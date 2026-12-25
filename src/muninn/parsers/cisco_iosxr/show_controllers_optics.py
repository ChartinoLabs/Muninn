"""Parse IOS-XR `show controllers optics`."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, placeholder
from ._optics import AlarmName, LaneNumber, alarm_counts, parse_ports

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics import (
        ShowControllersOpticsResultWithNulls,
    )


ThresholdName = Annotated[str, SchemaDoc("Threshold parameter and unit.")]
MeasurementName = Annotated[str, SchemaDoc("Measurement name and unit.")]
VendorField = Annotated[str, SchemaDoc("Vendor information field name.")]


class Limits(TypedDict, total=False):
    """Alarm and warning thresholds."""

    high_alarm: float
    low_alarm: float
    high_warning: float
    low_warning: float


class Lane(TypedDict, total=False):
    """Per-lane diagnostics."""

    laser_bias_ma: float
    tx_power_dbm: float
    rx_power_dbm: float
    output_frequency: str


class Diagnostics(TypedDict, total=False):
    """Single-port optical diagnostics."""

    optics_present: bool
    controller_state: str
    transport_admin_state: str
    laser_state: str
    loopback_host: str
    loopback_media: str
    host_squelch_status: str
    media_linkdown_prefec_degrade: str
    led_state: str
    fec_state: str
    power_mode: str
    dom_data_status: str
    last_link_flapped: str
    optics_type: str
    performance_monitoring: str
    detected_alarms: list[str]
    detected_los_lol_fault: str
    alarm_statistics: dict[AlarmName, int]
    polarization_supported: bool
    thresholds: dict[ThresholdName, Limits]
    measurements: dict[MeasurementName, float]
    lanes: dict[LaneNumber, Lane]
    vendor: dict[VendorField, str]
    band: str
    msa_itu_channel: int


class ShowControllersOpticsResult(Diagnostics, total=False):
    """Optical diagnostics for a single port or by port in wildcard output."""

    port: str
    ports: dict[InterfaceName, Diagnostics]


_MEASUREMENTS = {
    "TX Power": "tx_power_dbm",
    "Wavelength": "wavelength_nm",
    "Configured Tx Power": "configured_tx_power_dbm",
    "Configured Tx Power(mW)": "configured_tx_power_mw",
    "Configured CD High Threshold": "cd_high_threshold_ps_per_nm",
    "Configured CD lower Threshold": "cd_lower_threshold_ps_per_nm",
    "Configured OSNR lower Threshold": "osnr_lower_threshold_db",
    "Configured DGD Higher Threshold": "dgd_higher_threshold_ps",
    "Temperature": "temperature_celsius",
    "Voltage": "voltage_v",
    "Laser Bias Current": "laser_bias_current_percent",
    "Actual TX Power": "actual_tx_power_dbm",
    "RX Power": "rx_power_dbm",
    "LBC High Threshold": "lbc_high_threshold_percent",
    "Optical Signal to Noise Ratio": "optical_signal_to_noise_ratio_db",
    "Polarization Dependent Loss": "polarization_dependent_loss_db",
    "Differential Group Delay": "differential_group_delay_ps",
}
_VENDOR = {
    "form_factor",
    "optics_type",
    "name",
    "oui_number",
    "part_number",
    "rev_number",
    "serial_number",
    "pid",
    "vid",
    "hardware_version",
    "date_code",
    "firmware_version",
    "active",
    "inactive",
}


def _threshold(line: str, result: Diagnostics) -> None:
    label, _, values = line.partition(" Threshold(")
    unit, values = values.split(")", 1)
    key = label.lower().replace(".", "").replace(" ", "_") + "_" + unit.lower()
    names = ("high_alarm", "low_alarm", "high_warning", "low_warning")
    limits = {
        k: float(v)
        for k, v in zip(names, values.split(), strict=True)
        if not placeholder(v)
    }
    thresholds = result.setdefault("thresholds", {})
    check_new(thresholds, key, line)
    thresholds[key] = cast(Limits, limits)


_MISSING = r"N/A|--?|None|Unknown|Not set|Unavailable|Not Applicable"


def _lane(line: str, result: Diagnostics) -> None:
    number = r"[+-]?(?:\d+\.?\d*|\.\d+)"
    # Some unavailable readings retain their column's unit.
    values = re.sub(rf"({_MISSING}) (?:mA|dBm)\b", r"\1", line, flags=re.I)
    match = re.fullmatch(
        rf"(\d+)\s+({_MISSING}|{number} mA)\s+({_MISSING}|{number} dBm)"
        rf"\s+({_MISSING}|{number} dBm)(?:\s+({_MISSING}|{number}(?:\s*[a-zA-Z]+)?))?",
        values,
        re.I,
    )
    if not match:
        raise ValueError(f"Invalid lane: {line}")
    lane, bias, tx, rx, frequency = match.groups()
    entry: Lane = {}
    if not _missing(bias):
        entry["laser_bias_ma"] = float(bias.split()[0])
    if not _missing(tx):
        entry["tx_power_dbm"] = float(tx.split()[0])
    if not _missing(rx):
        entry["rx_power_dbm"] = float(rx.split()[0])
    if frequency and not _missing(frequency):
        entry["output_frequency"] = frequency
    lanes = result.setdefault("lanes", {})
    if lane in lanes:
        raise ValueError(f"Duplicate optics lane: {line}")
    lanes[lane] = entry


def _missing(value: str) -> bool:
    return placeholder(value) or value.lower() in {"not applicable", "unavailable"}


def _reading(result: Diagnostics, key: str, value: str, line: str) -> None:
    units = r"THz|nm|ps/nm|ps|dBm|dB|mW|%|V|Celsius"
    if not value or re.fullmatch(rf"(?:{_MISSING})(?:\s*(?:{units}))?", value, re.I):
        return
    match = re.fullmatch(r"([+-]?[\d.]+)\s*[a-zA-Z/%]+", value)
    if not match:
        raise ValueError(f"Invalid optics reading: {line}")
    readings = result.setdefault("measurements", {})
    check_new(readings, key, line)
    readings[key] = float(match[1])


def _carrier(line: str, result: Diagnostics) -> None:
    match = re.fullmatch(
        r"DWDM [Cc]arrier Info: (.+?), MSA ITU Channel=\s*(\S+), "
        r"Frequency=\s*(\S+?)\s*,(?: Wavelength=\s*(.+))?",
        line,
    )
    if not match:
        raise ValueError(f"Invalid DWDM carrier: {line}")
    if not _missing(match[1]):
        check_new(result, "band", line)
        result["band"] = match[1]
    if not _missing(match[2]):
        check_new(result, "msa_itu_channel", line)
        result["msa_itu_channel"] = int(match[2])
    _reading(result, "frequency_thz", match[3], line)
    if match[4]:
        _reading(result, "wavelength_nm", match[4], line)


def _measure(line: str, result: Diagnostics, *, strict: bool) -> None:
    label, _, value = line.partition("=")
    if label.strip() in _MEASUREMENTS:
        _reading(result, _MEASUREMENTS[label.strip()], value.strip(), line)
    elif line.startswith(("DWDM carrier Info:", "DWDM Carrier Info:")):
        _carrier(line, result)
    elif match := re.fullmatch(r"Chromatic Dispersion\s+(\S+\s+ps/nm)", line):
        _reading(result, "chromatic_dispersion_ps_per_nm", match[1], line)
    elif match := re.fullmatch(
        r"Configured CD-MIN\s+(\S+\s+ps/nm)\s+CD-MAX\s+(\S+\s+ps/nm)", line
    ):
        _reading(result, "cd_min_ps_per_nm", match[1], line)
        _reading(result, "cd_max_ps_per_nm", match[2], line)
    elif strict:
        raise ValueError(f"Invalid optics measurement: {line}")


def _label(line: str, result: Diagnostics, *, vendor: bool, strict: bool) -> None:
    label, _, value = line.partition(":")
    value = value.strip()
    key = "_".join(
        label.strip().lower().removesuffix("(yy/mm/dd)").replace("/", " ").split()
    )
    if not value:
        if strict:
            raise ValueError(f"Missing optics value: {line}")
        return
    if vendor and key in _VENDOR:
        if not _missing(value):
            fields = result.setdefault("vendor", {})
            check_new(fields, key, line)
            fields[key] = value
    elif key == "detected_alarms":
        if not _missing(value):
            check_new(result, key, line)
            result["detected_alarms"] = value.split()
    elif Diagnostics.__annotations__.get(key) is str:
        if not _missing(value):
            check_new(result, key, line)
            cast(dict[str, object], result)[key] = value
    elif strict:
        raise ValueError(f"Unknown optics property: {line}")


def _property(line: str, result: Diagnostics, *, vendor: bool, strict: bool) -> None:
    if "=" not in line and re.match(r"^[\w. ]+ Threshold\(", line):
        _threshold(line, result)
    elif line == "Polarization parameters not supported by optics":
        check_new(result, "polarization_supported", line)
        result["polarization_supported"] = False
    elif line == "Optics not present":
        check_new(result, "optics_present", line)
        result["optics_present"] = False
    elif "=" in line or line.startswith(
        ("Chromatic Dispersion ", "Configured CD-MIN ")
    ):
        _measure(line, result, strict=strict)
    else:
        _label(line, result, vendor=vendor, strict=strict)


_HEADINGS = {
    "Optics Status",
    "Alarm Status:",
    "Transceiver Vendor Details",
    "Detected Alarms:",
    "LOS/LOL/Fault Status:",
    "Alarm Statistics:",
    "THRESHOLD VALUES",
    "Parameter High Alarm Low Alarm High Warning Low Warning",
    "Lane Laser Bias TX Power RX Power Output Frequency",
}


def _diagnostics(rows: list[str], *, strict: bool = True) -> Diagnostics:
    result: Diagnostics = {}
    section = ""
    for line in rows:
        heading = " ".join(line.split())
        if heading in _HEADINGS or (not strict and line.startswith("Lane ")):
            section = heading
        elif SEPARATOR_DASH_SPACE_RE.fullmatch(line):
            continue
        elif section == "Detected Alarms:" and re.fullmatch(
            r"[A-Z][A-Z0-9_-]+(?:\s+[A-Z0-9_-]+)*", line
        ):
            result.setdefault("detected_alarms", []).extend(line.split())
        elif section == "Alarm Statistics:" and re.match(
            r"^[A-Z][A-Z0-9_-]+\s*=", line
        ):
            alarm_counts(line, result.setdefault("alarm_statistics", {}))
        elif section.startswith("Lane ") and re.match(r"^\d+(?:\s|$)", line):
            _lane(line, result)
        else:
            try:
                _property(
                    line,
                    result,
                    vendor=section == "Transceiver Vendor Details",
                    strict=strict,
                )
            except ValueError as exc:
                raise ValueError(f"Invalid optics property: {line}") from exc
    if not result:
        raise ValueError("No optical diagnostics")
    return result


@register(OS.CISCO_IOSXR, "show controllers optics *")
@register(
    OS.CISCO_IOSXR,
    r"show controllers optics (?P<port>\d+(?:/\d+)+)",
    doc_template="show controllers optics <port>",
)
class ShowControllersOpticsParser(
    BaseParser[ShowControllersOpticsResult, "ShowControllersOpticsResultWithNulls"]
):
    """Parse show controllers optics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersOpticsResult:
        """Preserve the single-port shape even when a Port heading is printed."""
        headings = re.findall(r"(?im)^[ \t]*Port[ \t]*:[ \t]*(.+)$", output)
        if len(headings) > 1 or re.search(r"(?i)controllers\s+optics\s+\*", output):
            return cast(ShowControllersOpticsResult, parse_ports(output, _diagnostics))

        # The released single-port parser ignores unfamiliar diagnostics.
        rows = [raw.strip() for raw in output.splitlines() if raw.strip()]
        result = cast(ShowControllersOpticsResult, _diagnostics(rows, strict=False))
        if headings and headings[0].strip() and not _missing(headings[0].strip()):
            result["port"] = canonical_interface_name(
                headings[0].strip(), os=OS.CISCO_IOSXR
            )
        return result
