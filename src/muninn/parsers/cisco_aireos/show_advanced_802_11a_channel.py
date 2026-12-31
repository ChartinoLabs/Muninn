"""Parse 'show advanced 802.11a channel' on Cisco AireOS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_aireos._aireos import (
    Field,
    cells,
    heading,
    lines,
    match,
    quantity,
    settings,
    subsections,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_aireos.show_advanced_802_11a_channel import (
        ShowAdvanced80211aChannelResultWithNulls,
    )


Band = Annotated[str, SchemaDoc("Auto-RF band in GHz.")]


class Leader(TypedDict, total=False):
    """Leader name and addresses."""

    name: str
    ipv4_address: str
    ipv6_address: str


class Sensitivity(TypedDict, total=False):
    """DCA sensitivity and threshold."""

    level: str
    threshold_db: int


class Channels(TypedDict, total=False):
    """Channel lists for one band."""

    allowed_channel_list: list[int]
    unused_channel_list: list[int]


class Measurements(TypedDict, total=False):
    """Channel statistics in the printed units."""

    minimum: str
    average: str
    maximum: str


class Contribution(TypedDict, total=False):
    """Inputs to channel selection."""

    noise: str
    interference: str
    load: str
    device_aware: str


class ShowAdvanced80211aChannelResult(TypedDict, total=False):
    """Leader automatic channel assignment."""

    channel_assignment_mode: str
    channel_update_interval_seconds: int
    anchor_time_hour: int
    cleanair_event_driven_rrm_option: str
    channel_assignment_leader: Leader
    last_run_seconds_ago: int | str
    last_run_time_seconds: int
    dca_sensitivity: Sensitivity
    dca_802_11n_ac_channel_width_mhz: int
    dca_minimum_energy_limit_dbm: int
    dca_outdoor_ap_option: str
    update_contribution: Contribution
    channel_energy_levels: Measurements
    channel_dwell_times: Measurements
    auto_rf_channels_ghz: dict[Band, Channels]


def _last_run(value: str) -> int | str | None:
    if value.endswith(" seconds ago"):
        return quantity("seconds ago")(value)
    return value


def _leader(value: str) -> dict:
    row = match(r"(.+?)\s+\(([^)]+)\)\s+\(([^)]+)\)", value)
    return cells(value, ("name", "ipv4_address", "ipv6_address"), row.groups())


def _sensitivity(value: str) -> dict:
    row = match(r"(.+?)\s+\((\S+) dB\)", value)
    return cells(value, ("level", ("threshold_db", int)), row.groups())


def _channels(value: str) -> list[int]:
    return [int(channel) for channel in value.split(",")]


def _unwrap(rows: list[str]) -> list[str]:
    joined: list[str] = []
    for row in rows:
        if joined and joined[-1].endswith(",") and re.fullmatch(r"\s+[\d,]+", row):
            joined[-1] += row.strip()
        else:
            joined.append(row)
    return joined


_LABELS: dict[str, Field] = {
    "Channel Assignment Mode": "channel_assignment_mode",
    "Channel Update Interval": ("channel_update_interval_seconds", quantity("seconds")),
    "Anchor time (Hour of the day)": ("anchor_time_hour", int),
    "CleanAir Event-driven RRM option": "cleanair_event_driven_rrm_option",
    "Channel Assignment Leader": ("channel_assignment_leader", _leader),
    "Last Run": ("last_run_seconds_ago", _last_run),
    "Last Run Time": ("last_run_time_seconds", quantity("seconds")),
    "DCA Sensitivity Level": ("dca_sensitivity", _sensitivity),
    "DCA 802.11n/ac Channel Width": (
        "dca_802_11n_ac_channel_width_mhz",
        quantity("MHz"),
    ),
    "DCA Minimum Energy Limit": ("dca_minimum_energy_limit_dbm", quantity("dBm")),
    "DCA Outdoor AP option": "dca_outdoor_ap_option",
}
_CONTRIBUTION: dict[str, Field] = {
    "Noise": "noise",
    "Interference": "interference",
    "Load": "load",
    "Device Aware": "device_aware",
}

_MEASURES = {"Minimum": "minimum", "Average": "average", "Maximum": "maximum"}
_LISTS: dict[str, Field] = {
    "Allowed Channel List": ("allowed_channel_list", _channels),
    "Unused Channel List": ("unused_channel_list", _channels),
}
_BANDS = {
    "802.11a 5 GHz Auto-RF Channel List": "5",
    "802.11a 4.9 GHz Auto-RF Channel List": "4.9",
}
_SECTIONS: dict[str, tuple[str, dict[str, Field]]] = {
    "Update Contribution": ("update_contribution", _CONTRIBUTION),
    "Channel Energy Levels": ("channel_energy_levels", _MEASURES),
    "Channel Dwell Times": ("channel_dwell_times", _MEASURES),
}


@register(OS.CISCO_AIREOS, "show advanced 802.11a channel")
class ShowAdvanced80211aChannelParser(
    BaseParser[
        ShowAdvanced80211aChannelResult, "ShowAdvanced80211aChannelResultWithNulls"
    ]
):
    """Parse 'show advanced 802.11a channel'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowAdvanced80211aChannelResult:
        """Read leader settings and join wrapped channel lists by band."""
        rows = lines(output)
        if heading(rows[0]) != "Leader Automatic Channel Assignment":
            raise ValueError(rows[0])
        groups = subsections(_unwrap(rows[1:]), set(_BANDS) | set(_SECTIONS))
        result = settings(groups.pop(""), _LABELS)
        for title, entries in groups.items():
            if title in _BANDS:
                if channels := settings(entries, _LISTS):
                    result.setdefault("auto_rf_channels_ghz", {})[_BANDS[title]] = (
                        channels
                    )
            else:
                key, labels = _SECTIONS[title]
                if values := settings(entries, labels):
                    result[key] = values
        if not result:
            raise ValueError("Missing automatic channel assignment")
        return cast(ShowAdvanced80211aChannelResult, result)
