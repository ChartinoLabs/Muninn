"""Parse 'show 802.11a cleanair config' on Cisco AireOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    dotted,
    lines,
    present,
    put,
    settings,
    subsections,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_802_11a_cleanair_config import (
        Show80211aCleanairConfigResultWithNulls,
    )


DeviceType = Annotated[str, SchemaDoc("Interference device type.")]


class AirQuality(TypedDict, total=False):
    """Air quality reporting and alarm settings."""

    air_quality_reporting: str
    air_quality_reporting_period_minutes: int
    air_quality_alarms: str
    air_quality_alarm_threshold: int
    unclassified_interference: str
    unclassified_severity_threshold: int


class AdditionalSettings(TypedDict, total=False):
    """Event-driven RRM, rogue, and persistent device settings."""

    cleanair_ed_rrm_state: str
    cleanair_ed_rrm_sensitivity: str
    cleanair_ed_rrm_custom_threshold: int
    cleanair_rogue_contribution: str
    cleanair_rogue_duty_cycle_threshold: int
    cleanair_persistent_devices_state: str
    cleanair_persistent_device_propagation: str


class Interference(TypedDict, total=False):
    """Interference reporting and alarm policies."""

    interference_device_reporting: str
    interference_device_alarms: str
    interference_device_types: dict[DeviceType, str]
    types_triggering_alarms: dict[DeviceType, str]


class Show80211aCleanairConfigResult(TypedDict, total=False):
    """CleanAir configuration by section."""

    clean_air_solution: str
    air_quality_settings: AirQuality
    interference_device_settings: Interference
    additional_clean_air_settings: AdditionalSettings


_QUALITY: dict[str, Field] = {
    "Air Quality Reporting": "air_quality_reporting",
    "Air Quality Reporting Period (min)": ("air_quality_reporting_period_minutes", int),
    "Air Quality Alarms": "air_quality_alarms",
    "Air Quality Alarm Threshold": ("air_quality_alarm_threshold", int),
    "Unclassified Interference": "unclassified_interference",
    "Unclassified Severity Threshold": ("unclassified_severity_threshold", int),
}
_ADDITIONAL: dict[str, Field] = {
    "CleanAir ED-RRM State": "cleanair_ed_rrm_state",
    "CleanAir ED-RRM Sensitivity": "cleanair_ed_rrm_sensitivity",
    "CleanAir ED-RRM Custom Threshold": ("cleanair_ed_rrm_custom_threshold", int),
    "CleanAir Rogue Contribution": "cleanair_rogue_contribution",
    "CleanAir Rogue Duty-Cycle Threshold": ("cleanair_rogue_duty_cycle_threshold", int),
    "CleanAir Persistent Devices state": "cleanair_persistent_devices_state",
    "CleanAir Persistent Device Propagation": "cleanair_persistent_device_propagation",
}

_TYPES = {
    "Interference Device Types:": "interference_device_types",
    "Interference Device Types Triggering Alarms:": "types_triggering_alarms",
}


def _interference(rows: list[str]) -> dict:
    groups = subsections(rows, set(_TYPES))
    result = settings(
        groups.pop(""),
        {
            "Interference Device Reporting": "interference_device_reporting",
            "Interference Device Alarms": "interference_device_alarms",
        },
    )
    for title, entries in groups.items():
        types: dict[str, str] = {}
        for row in entries:
            label, value = dotted(row)
            if present(value):
                put(types, label, value, row)
        if types:
            result[_TYPES[title]] = types
    return result


@register(OS.CISCO_AIREOS, "show 802.11a cleanair config")
class Show80211aCleanairConfigParser(
    BaseParser[
        Show80211aCleanairConfigResult, "Show80211aCleanairConfigResultWithNulls"
    ]
):
    """Parse 'show 802.11a cleanair config'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> Show80211aCleanairConfigResult:
        """Keep reporting and alarm selections separate for each interference type."""
        groups = subsections(
            lines(output),
            {
                "Air Quality Settings:",
                "Interference Device Settings:",
                "Additional Clean Air Settings:",
            },
        )
        result = settings(groups[""], {"Clean Air Solution": "clean_air_solution"})
        if quality := settings(groups.get("Air Quality Settings:", []), _QUALITY):
            result["air_quality_settings"] = quality
        if devices := _interference(groups.get("Interference Device Settings:", [])):
            result["interference_device_settings"] = devices
        if extra := settings(
            groups.get("Additional Clean Air Settings:", []), _ADDITIONAL
        ):
            result["additional_clean_air_settings"] = extra
        if not result:
            raise ValueError("Missing CleanAir settings")
        return cast(Show80211aCleanairConfigResult, result)
