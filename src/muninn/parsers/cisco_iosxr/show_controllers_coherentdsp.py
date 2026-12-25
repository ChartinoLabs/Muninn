"""Parse IOS-XR show controllers coherentDSP <port>."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import Lines, check_new, placeholder, without_prompt
from ._optics import AlarmName, alarm_counts

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_coherentdsp import (
        ShowControllersCoherentDSPResultWithNulls,
    )


class BerThresholds(TypedDict, total=False):
    """Signal failure and signal degrade thresholds."""

    sf: float
    sd: float


class ShowControllersCoherentDSPResult(TypedDict, total=False):
    """Coherent DSP state, alarms, and bit error rates."""

    port: str
    controller_state: str
    inherited_secondary_state: str
    configured_secondary_state: str
    derived_state: str
    loopback_mode: str
    ber_thresholds: BerThresholds
    performance_monitoring: str
    bandwidth_gbps: float
    alarm_information: dict[AlarmName, int]
    detected_alarms: list[str]
    prefec_ber: float
    postfec_ber: float
    q_factor_db: float
    q_margin_db: float
    fec_mode: str


_READINGS = {
    "Bandwidth": ("bandwidth_gbps", "Gb/s"),
    "PREFEC BER": ("prefec_ber", ""),
    "POSTFEC BER": ("postfec_ber", ""),
    "Q-Factor": ("q_factor_db", "dB"),
    "Q-Margin": ("q_margin_db", "dB"),
}


def _thresholds(line: str, value: str) -> BerThresholds:
    match = re.fullmatch(r"SF\s*=\s*(\S+)\s+SD\s*=\s*(\S+)", value)
    if not match:
        raise ValueError(f"Invalid BER thresholds: {line}")
    limits: BerThresholds = {}
    if not placeholder(match[1]):
        limits["sf"] = float(match[1])
    if not placeholder(match[2]):
        limits["sd"] = float(match[2])
    return limits


def _property(result: ShowControllersCoherentDSPResult, line: str) -> None:
    label, _, value = line.partition(":")
    label = " ".join(label.split())
    value = value.strip()
    field = label.lower().replace(" ", "_")
    if label in _READINGS:
        field, unit = _READINGS[label]
        if not placeholder(value) and not value.endswith(unit):
            raise ValueError(f"Invalid reading: {line}")
        value = value.removesuffix(unit).strip()
    check_new(result, field, line)
    if (
        not value
        or field not in ShowControllersCoherentDSPResult.__annotations__
        or field == "alarm_information"
    ):
        raise ValueError(f"Invalid DSP property: {line}")
    if placeholder(value):
        return
    if field == "port":
        result["port"] = canonical_interface_name(value, os=OS.CISCO_IOSXR)
    elif field == "ber_thresholds":
        result["ber_thresholds"] = _thresholds(line, value)
    elif field == "detected_alarms":
        result["detected_alarms"] = value.split()
    elif label in _READINGS:
        cast(dict[str, object], result)[field] = float(value)
    else:
        cast(dict[str, object], result)[field] = value


@register(
    OS.CISCO_IOSXR,
    r"show controllers coherentDSP (?P<port>\d+(?:/\d+)+)",
    doc_template="show controllers coherentDSP <port>",
)
class ShowControllersCoherentDSPParser(
    BaseParser[
        ShowControllersCoherentDSPResult, "ShowControllersCoherentDSPResultWithNulls"
    ]
):
    """Parse show controllers coherentDSP <port>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersCoherentDSPResult:
        """Read show controllers coherentDSP output."""
        lines = Lines(without_prompt(output))
        result: ShowControllersCoherentDSPResult = {}
        alarms = False
        while lines.line:
            line = lines.require(".+")[0]
            if line in {
                "Bit Error Rate Information",
                "OTU TTI Received",
                "Alarm Information:",
            }:
                alarms = line == "Alarm Information:"
            elif alarms and ":" not in line:
                alarm_counts(line, result.setdefault("alarm_information", {}))
            else:
                alarms = False
                try:
                    _property(result, line)
                except ValueError as exc:
                    raise ValueError(f"Invalid DSP property: {line}") from exc
        if not result:
            raise ValueError("No coherent DSP data")
        return result
