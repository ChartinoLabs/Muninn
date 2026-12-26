"""Parse show ap dot11 5ghz channel on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._wireless_detail import (
    Field,
    present,
    quantity,
    read_setting,
    settings,
    split_list,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ap_dot11_5ghz_channel import (
        ShowApDot115GhzChannelResultWithNulls,
    )


class Contribution(TypedDict, total=False):
    """Channel assignment inputs."""

    noise: str
    interference: str
    load: str
    device_aware: str


class ChannelLeader(TypedDict):
    """Reported leader and management addresses."""

    name: str
    ipv4_address: NotRequired[str]
    ipv6_address: NotRequired[str]


class Sensitivity(TypedDict):
    """DCA sensitivity level and threshold."""

    level: str
    threshold_db: NotRequired[int]


class EnergyLevels(TypedDict, total=False):
    """Measured channel energy."""

    minimum_dbm: int
    average_dbm: int
    maximum_dbm: int


class DwellTimes(TypedDict, total=False):
    """Dwell times in the printed combination of time units."""

    minimum: str
    average: str
    maximum: str


class AutoRfChannels(TypedDict, total=False):
    """5 GHz channels by usage."""

    allowed_channel_list: list[int]
    unused_channel_list: list[int]


class ShowApDot115GhzChannelResult(TypedDict, total=False):
    """Settings and measurements for automatic channel assignment."""

    automatic_channel_assignment: str
    channel_assignment_mode: str
    channel_update_interval_seconds: int
    channel_update_interval_hours: int
    anchor_time_hour: int
    channel_update_contribution: Contribution
    cleanair_event_driven_rrm_option: str
    zero_wait_dfs: str
    channel_assignment_leader: ChannelLeader
    last_run_seconds_ago: int | str
    dca_sensitivity: Sensitivity
    dca_802_11n_ac_channel_width: str
    dca_802_11n_ac_channel_width_mhz: int
    dbs_max_channel_width_mhz: int
    dca_minimum_energy_limit_dbm: int
    dca_aggressive_on_startup: str
    channel_energy_levels: EnergyLevels
    channel_dwell_times: DwellTimes
    auto_rf_channel_list: AutoRfChannels


def _leader(value: str) -> ChannelLeader:
    row = re.fullmatch(r"(\S+) \(([^)]+)\)(?: \(([^)]+)\))?", value)
    if not row:
        raise ValueError(value)
    leader = ChannelLeader(name=row[1])
    if present(row[2]):
        leader["ipv4_address"] = row[2]
    if row[3] and present(row[3]):
        leader["ipv6_address"] = row[3]
    return leader


def _sensitivity(value: str) -> Sensitivity:
    level, _, threshold = value.partition(":")
    result = Sensitivity(level=level.strip())
    if present(threshold.strip()):
        reading = quantity("dB")(threshold.strip())
        if reading is not None:
            result["threshold_db"] = reading
    return result


def _last_run(value: str) -> int | str | None:
    if value[0].isalpha() and not value.endswith(" seconds ago"):
        return value
    return quantity("seconds ago")(value)


def _channels(value: str) -> list[int]:
    return [int(channel) for channel in split_list(value)]


_LABELS: dict[str, Field] = {
    "Channel Assignment Mode": "channel_assignment_mode",
    "Anchor time (Hour of the day)": ("anchor_time_hour", int),
    "CleanAir Event-driven RRM option": "cleanair_event_driven_rrm_option",
    "Zero Wait DFS": "zero_wait_dfs",
    "Channel Assignment Leader": ("channel_assignment_leader", _leader),
    "Last Run": ("last_run_seconds_ago", _last_run),
    "DCA Sensitivity Level": ("dca_sensitivity", _sensitivity),
    "DBS Max Channel Width": ("dbs_max_channel_width_mhz", quantity("MHz")),
    "DCA Minimum Energy Limit": ("dca_minimum_energy_limit_dbm", quantity("dBm")),
    "DCA Aggressive on startup": "dca_aggressive_on_startup",
}

_SECTIONS: dict[str, tuple[str, dict[str, Field]]] = {
    "Channel Update Contribution": (
        "channel_update_contribution",
        {
            "Noise": "noise",
            "Interference": "interference",
            "Load": "load",
            "Device Aware": "device_aware",
        },
    ),
    "Channel Energy Levels": (
        "channel_energy_levels",
        {
            "Minimum": ("minimum_dbm", quantity("dBm")),
            "Average": ("average_dbm", quantity("dBm")),
            "Maximum": ("maximum_dbm", quantity("dBm")),
        },
    ),
    "Channel Dwell Times": (
        "channel_dwell_times",
        {"Minimum": "minimum", "Average": "average", "Maximum": "maximum"},
    ),
    "802.11a 5 GHz Auto-RF Channel List": (
        "auto_rf_channel_list",
        {
            "Allowed Channel List": ("allowed_channel_list", _channels),
            "Unused Channel List": ("unused_channel_list", _channels),
        },
    ),
}


def _setting(line: str, values: dict, seen: set[str]) -> None:
    label, _, value = line.partition(":")
    label = label.strip()
    if label == "Channel Update Interval":
        spec: Field = (
            ("channel_update_interval_hours", quantity("Hours"))
            if value.endswith(" Hours")
            else ("channel_update_interval_seconds", quantity("seconds"))
        )
    elif label == "DCA 802.11n/ac Channel Width":
        spec = (
            ("dca_802_11n_ac_channel_width_mhz", quantity("MHz"))
            if value.endswith(" MHz")
            else "dca_802_11n_ac_channel_width"
        )
    else:
        read_setting(line, _LABELS, values, seen)
        return
    if label in seen:
        raise ValueError(f"Repeated channel setting: {line}")
    seen.add(label)
    read_setting(line, {label: spec}, values, seen)


@register(OS.CISCO_IOSXE, "show ap dot11 5ghz channel")
class ShowApDot115GhzChannelParser(
    BaseParser[ShowApDot115GhzChannelResult, "ShowApDot115GhzChannelResultWithNulls"]
):
    """Parse show ap dot11 5ghz channel."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApDot115GhzChannelResult:
        """Read the CLI output."""
        lines = Lines(output, cls.command)
        role = lines.expect(r"(\S+) Automatic Channel Assignment")[1]
        values: dict = {"automatic_channel_assignment": role}
        seen: set[str] = set()
        while lines.next_line:
            line = lines.rows.popleft()
            if line in _SECTIONS:
                key, labels = _SECTIONS[line]
                if key in values:
                    raise ValueError(f"Duplicate section: {line}")
                values[key] = settings(lines, labels)
            else:
                _setting(line, values, seen)
        return cast(ShowApDot115GhzChannelResult, values)
