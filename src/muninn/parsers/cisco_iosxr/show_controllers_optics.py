"""Parse IOS-XR `show controllers optics`."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics import (
        ShowControllersOpticsResultWithNulls,
    )


AlarmName = Annotated[str, SchemaDoc("Alarm name.")]
ThresholdName = Annotated[str, SchemaDoc("Threshold parameter and unit.")]
MeasurementName = Annotated[str, SchemaDoc("Measurement name and unit.")]
LaneNumber = Annotated[str, SchemaDoc("Optical lane number.")]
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


class ShowControllersOpticsResult(TypedDict, total=False):
    """Single-port optical diagnostics."""

    port: str
    controller_state: str
    transport_admin_state: str
    laser_state: str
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


_MEASUREMENTS = {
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
}


def _threshold(line: str, result: ShowControllersOpticsResult) -> None:
    label, _, values = line.partition(" Threshold(")
    unit, values = values.split(")", 1)
    key = label.lower().replace(".", "").replace(" ", "_") + "_" + unit.lower()
    names = ("high_alarm", "low_alarm", "high_warning", "low_warning")
    limits = {
        k: float(v)
        for k, v in zip(names, values.split(), strict=True)
        if v not in {"N/A", "-", "None"}
    }
    result.setdefault("thresholds", {})[key] = cast(Limits, limits)


def _lane(line: str, result: ShowControllersOpticsResult) -> None:
    match = re.fullmatch(
        r"(\d+)\s+(N/A|-?[\d.]+ mA)\s+(N/A|[+-]?[\d.]+ dBm)\s+"
        r"(N/A|[+-]?[\d.]+ dBm)\s+(N/A|-|None|[+-]?[\d.]+(?:\s*[a-zA-Z]+)?)",
        line,
    )
    if not match:
        raise ValueError(f"Invalid lane: {line}")
    lane, bias, tx, rx, frequency = match.groups()
    entry: Lane = {}
    if bias != "N/A":
        entry["laser_bias_ma"] = float(bias.removesuffix(" mA"))
    if tx != "N/A":
        entry["tx_power_dbm"] = float(tx.removesuffix(" dBm"))
    if rx != "N/A":
        entry["rx_power_dbm"] = float(rx.removesuffix(" dBm"))
    if frequency not in {"N/A", "-", "None"}:
        entry["output_frequency"] = frequency
    lanes = result.setdefault("lanes", {})
    if lane in lanes:
        raise ValueError(f"Duplicate optics lane: {lane}")
    lanes[lane] = entry


def _measure(line: str, result: ShowControllersOpticsResult) -> None:
    label, _, value = line.partition("=")
    if label.strip() in _MEASUREMENTS and value.strip() not in {"", "N/A", "-", "None"}:
        number = re.fullmatch(r"([+-]?[\d.]+)\s*[a-zA-Z/%]+", value.strip())
        if not number:
            raise ValueError(f"Invalid optics reading: {line}")
        key = _MEASUREMENTS[label.strip()]
        result.setdefault("measurements", {})[key] = float(number[1])
    elif match := re.fullmatch(
        r"DWDM carrier Info: (.+), MSA ITU Channel=(\d+), Frequency=([\d.]+)THz,", line
    ):
        result["band"] = match[1]
        result["msa_itu_channel"] = int(match[2])
        result.setdefault("measurements", {})["frequency_thz"] = float(match[3])
    elif line.startswith("Chromatic Dispersion "):
        result.setdefault("measurements", {})["chromatic_dispersion_ps_per_nm"] = float(
            line.split()[2]
        )
    elif line.startswith("Configured CD-MIN "):
        _, _, low, _, _, high, _ = line.split()
        result.setdefault("measurements", {})["cd_min_ps_per_nm"] = float(low)
        result["measurements"]["cd_max_ps_per_nm"] = float(high)
    elif line.startswith("DWDM carrier Info:"):
        raise ValueError(f"Invalid DWDM carrier: {line}")


def _label(line: str, result: ShowControllersOpticsResult, *, vendor: bool) -> None:
    label, _, value = line.partition(":")
    value = value.strip()
    if value in {"", "-", "N/A", "None", "Not Applicable"}:
        return
    key = "_".join(
        label.strip().lower().removesuffix("(yy/mm/dd)").replace("/", " ").split()
    )
    if vendor and key in _VENDOR:
        result.setdefault("vendor", {})[key] = value
    elif key == "port":
        result["port"] = canonical_interface_name(value, os=OS.CISCO_IOSXR)
    elif ShowControllersOpticsResult.__annotations__.get(key) is str:
        cast(dict[str, object], result)[key] = value


def _property(line: str, result: ShowControllersOpticsResult, *, vendor: bool) -> None:
    if "=" not in line and re.match(r"^[\w. ]+ Threshold\(", line):
        _threshold(line, result)
    elif line == "Polarization parameters not supported by optics":
        result["polarization_supported"] = False
    elif "=" in line or line.startswith(
        ("Chromatic Dispersion ", "Configured CD-MIN ")
    ):
        _measure(line, result)
    elif ":" in line:
        _label(line, result, vendor=vendor)


def _alarm_counts(line: str, result: ShowControllersOpticsResult) -> None:
    for pair in re.split(r"\s+(?=[A-Z][A-Z0-9_-]*\s*=)", line):
        alarm, count = pair.split("=")
        if count.strip() not in {"", "N/A", "-"}:
            result.setdefault("alarm_statistics", {})[alarm.strip()] = int(count)


@register(OS.CISCO_IOSXR, r"show controllers optics (?P<port>\d+(?:/\d+)+)")
class ShowControllersOpticsParser(
    BaseParser[ShowControllersOpticsResult, "ShowControllersOpticsResultWithNulls"]
):
    """Parse show controllers optics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersOpticsResult:
        """Extract controllers optics data."""
        result: ShowControllersOpticsResult = {}
        section = ""
        for raw in output.splitlines():
            line = raw.strip()
            if line in {
                "Transceiver Vendor Details",
                "Detected Alarms:",
                "LOS/LOL/Fault Status:",
                "Alarm Statistics:",
                "THRESHOLD VALUES",
            }:
                section = line
            elif line.startswith("Lane "):
                section = "Lane"
            elif section == "Detected Alarms:" and re.fullmatch(
                r"[A-Z][A-Z0-9_-]+(?:\s+[A-Z0-9_-]+)*", line
            ):
                result.setdefault("detected_alarms", []).extend(line.split())
            elif section == "Alarm Statistics:" and re.match(
                r"^[A-Z][A-Z0-9_-]+\s*=", line
            ):
                _alarm_counts(line, result)
            elif section == "Lane" and re.match(r"^\d+(?:\s|$)", line):
                _lane(line, result)
            else:
                _property(line, result, vendor=section == "Transceiver Vendor Details")
        if not result or set(result) == {"port"}:
            raise ValueError("No optical diagnostics")
        return result
