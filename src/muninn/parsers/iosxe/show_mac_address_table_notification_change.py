"""Parse IOS-XE show mac address-table notification change."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._mac_address_table import number, unset
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_mac_address_table_notification_change import (
        ShowMacAddressTableNotificationChangeResultWithNulls,
    )


class ShowMacAddressTableNotificationChangeResult(TypedDict, total=False):
    """MAC notification states, counters, and history."""

    notification_feature: str
    notification_interval_seconds: int
    mac_addresses_added: int
    mac_addresses_removed: int
    notifications_sent_to_nms: int
    max_history_entries: int
    current_history_table_length: int
    notification_traps: str
    history_table: list[str]


_COUNTERS = {
    "Interval between Notification Traps": "notification_interval_seconds",
    "Number of MAC Addresses Added": "mac_addresses_added",
    "Number of MAC Addresses Removed": "mac_addresses_removed",
    "Number of Notifications sent to NMS": "notifications_sent_to_nms",
    "Maximum Number of entries configured in History Table": "max_history_entries",
    "Current History Table Length": "current_history_table_length",
}


def _field(line: str) -> tuple[str, str | int | None]:
    if match := re.fullmatch(r"MAC Notification Feature is (.+) on the switch", line):
        return "notification_feature", match[1]
    if match := re.fullmatch(r"MAC Notification Traps are (.+)", line):
        return "notification_traps", match[1]
    label, sep, value = line.partition(":")
    key = _COUNTERS.get(label.strip())
    if not key or not sep:
        raise ValueError(f"Invalid MAC notification field: {line}")
    value = value.strip()
    if key == "notification_interval_seconds" and not unset(value):
        if not value.endswith(" secs"):
            raise ValueError(f"Invalid MAC notification interval: {line}")
        value = value.removesuffix(" secs")
    return key, number(value, line)


@register(OS.CISCO_IOSXE, "show mac address-table notification change")
class ShowMacAddressTableNotificationChangeParser(
    BaseParser[
        ShowMacAddressTableNotificationChangeResult,
        "ShowMacAddressTableNotificationChangeResultWithNulls",
    ]
):
    """Parse MAC address change notification status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressTableNotificationChangeResult:
        """Keep disabled states and explicitly empty history."""
        fields: dict[str, str | int | list[str]] = {}
        seen: set[str] = set()
        for raw in command_body(output, cls.command).splitlines():
            line = raw.strip()
            if not line:
                continue
            if "history_table" in fields:
                if SEPARATOR_DASH_RE.fullmatch(line):
                    continue
                raise ValueError(f"Unrecognized MAC notification history row: {line}")
            if line == "History Table contents":
                fields["history_table"] = []
                continue
            key, value = _field(line)
            if key in seen:
                raise ValueError(f"Duplicate MAC notification field: {line}")
            seen.add(key)
            if value is not None and not (isinstance(value, str) and unset(value)):
                fields[key] = value
        if "history_table" in fields and fields.get("current_history_table_length"):
            raise ValueError("Missing MAC notification history rows")
        if not seen:
            raise ValueError("No MAC notification status found")
        return cast(ShowMacAddressTableNotificationChangeResult, fields)
