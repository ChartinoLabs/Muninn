"""Parse Extreme EXOS 'show switch' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.extreme_exos._exos_fields import fields, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.extreme_exos.show_switch import ShowSwitchResultWithNulls

ConfigName = Annotated[str, SchemaDoc("Saved configuration filename.")]


class Configuration(TypedDict):
    """Software and timestamp of a saved configuration."""

    created_by: str
    version: str
    size_bytes: int
    saved_on: str


class Timezone(TypedDict):
    """GMT offset and daylight saving schedule."""

    auto_dst: str
    gmt_offset_minutes: int
    dst_minutes: NotRequired[int]
    dst_status: NotRequired[str]
    dst_begins: NotRequired[str]
    dst_ends: NotRequired[str]


class ShowSwitchResult(TypedDict, total=False):
    """System identity, health, time, software, and configuration status."""

    sys_name: str
    sys_location: str
    sys_contact: str
    system_mac: str
    system_type: str
    sys_health_check: str
    recovery_mode: str
    system_watchdog: str
    trusted_delivery: str
    current_time: str
    timezone: Timezone
    boot_time: str
    boot_count: int
    next_reboot: str
    system_uptime: str
    current_state: str
    image_selected: str
    image_booted: str
    primary_version: str
    primary_patch: str
    secondary_version: str
    secondary_patch: str
    config_selected: str
    config_booted: str
    config_automatic: str
    configurations: dict[ConfigName, Configuration]
    laa_mac: str


_LABELS = {
    "SysName": "sys_name",
    "SysLocation": "sys_location",
    "SysContact": "sys_contact",
    "System MAC": "system_mac",
    "System Type": "system_type",
    "SysHealth check": "sys_health_check",
    "Recovery Mode": "recovery_mode",
    "System Watchdog": "system_watchdog",
    "Trusted Delivery": "trusted_delivery",
    "Current Time": "current_time",
    "Boot Time": "boot_time",
    "Boot Count": "boot_count",
    "Next Reboot": "next_reboot",
    "System UpTime": "system_uptime",
    "Current State": "current_state",
    "Image Selected": "image_selected",
    "Image Booted": "image_booted",
    "Primary ver": "primary_version",
    "Secondary ver": "secondary_version",
    "Config Selected": "config_selected",
    "Config Booted": "config_booted",
    "Config Automatic": "config_automatic",
    "LAA MAC": "laa_mac",
}


def _timezone(value: str, rows: list[str]) -> Timezone:
    match = re.fullmatch(
        r"\[Auto DST (.+)\] GMT Offset: (-?\d+) minutes, name is not set\.", value
    )
    if not match:
        raise ValueError(f"Invalid timezone: {value}")
    zone = Timezone(auto_dst=match[1], gmt_offset_minutes=int(match[2]))
    seen: set[str] = set()
    while rows and rows[0].startswith("DST "):
        row = rows.pop(0)
        label = row.split()[1]
        if label in seen:
            raise ValueError(f"Duplicate DST field: {row}")
        seen.add(label)
        if match := re.fullmatch(
            r"DST of (\d+) minutes is currently (.+), name is not set\.", row
        ):
            zone["dst_minutes"] = int(match[1])
            zone["dst_status"] = match[2]
        elif row.startswith("DST begins "):
            zone["dst_begins"] = row.removeprefix("DST begins ")
        elif row.startswith("DST ends "):
            zone["dst_ends"] = row.removeprefix("DST ends ")
        else:
            raise ValueError(f"Invalid DST line: {row}")
    return zone


def _setting(result: dict[str, object], row: str, rows: list[str]) -> None:
    label, sep, value = row.partition(":")
    value = value.strip()
    if label == "Timezone":
        insert(result, "timezone", _timezone(value, rows), row)
        return
    if not sep or label not in _LABELS:
        raise ValueError(f"Invalid switch field: {row}")
    if populated(value):
        key = _LABELS[label]
        parsed = fields(row, {key: value}, numbers=("boot_count",))
        insert(result, key, parsed[key], row)
    if (
        label in ("Primary ver", "Secondary ver")
        and rows
        and re.fullmatch(r"patch\S+", rows[0])
    ):
        insert(result, label.split()[0].lower() + "_patch", rows.pop(0), row)


@register(OS.EXTREME_EXOS, "show switch")
class ShowSwitchParser(BaseParser[ShowSwitchResult, "ShowSwitchResultWithNulls"]):
    """Parse 'show switch'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.PLATFORM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSwitchResult:
        """Parse the output of 'show switch'."""
        rows = [line.strip() for line in lines(output)]
        result: dict[str, object] = {}
        configs: dict[str, Configuration] = {}
        while rows:
            row = rows.pop(0)
            if match := re.fullmatch(r"(\S+)\s+Created by (.+) version (\S+)", row):
                if not rows or not (
                    saved := re.fullmatch(r"(\d+) bytes saved on (.+)", rows[0])
                ):
                    raise ValueError(
                        f"Missing configuration details: {row}, {rows[:1]}"
                    )
                rows.pop(0)
                config = Configuration(
                    created_by=match[2],
                    version=match[3],
                    size_bytes=int(saved[1]),
                    saved_on=saved[2],
                )
                insert(configs, match[1], config, row)
            else:
                _setting(result, row, rows)
        if configs:
            result["configurations"] = configs
        if "system_type" not in result:
            raise ValueError("Missing system type")
        return cast(ShowSwitchResult, result)
