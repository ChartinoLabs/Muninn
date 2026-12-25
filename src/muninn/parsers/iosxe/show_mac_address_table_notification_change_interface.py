"""Parse IOS-XE show mac address-table notification change interface <interface>."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

from ._etherchannel import VALUE
from ._fields import cli_lines
from ._lag import columns, present
from ._switching import interface_key
from ._switching_ports import PORT_ARGUMENT, port_rows

if TYPE_CHECKING:
    from ...nulls.iosxe.show_mac_address_table_notification_change_interface import (
        ShowMacAddressTableNotificationChangeInterfaceResultWithNulls,
    )


class NotificationTraps(TypedDict, total=False):
    """Trap settings for MAC additions and removals."""

    mac_added_trap: str
    mac_removed_trap: str


class ShowMacAddressTableNotificationChangeInterfaceResult(TypedDict):
    """Global notification status and per-interface traps."""

    notification_feature: NotRequired[str]
    interfaces: dict[InterfaceName, NotificationTraps]


_ROW = re.compile(rf"({INTERFACE_NAME})\s+{VALUE}\s+{VALUE}")


@register(
    OS.CISCO_IOSXE,
    r"show mac address-table notification change interface "
    rf"(?P<interface>{PORT_ARGUMENT})",
    doc_template="show mac address-table notification change interface <interface>",
)
class ShowMacAddressTableNotificationChangeInterfaceParser(
    BaseParser[
        ShowMacAddressTableNotificationChangeInterfaceResult,
        "ShowMacAddressTableNotificationChangeInterfaceResultWithNulls",
    ]
):
    """Parse show mac address-table notification change interface <interface>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MAC, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowMacAddressTableNotificationChangeInterfaceResult:
        """Read MAC notification status and trap settings."""
        lines = cli_lines(output, aligned=True)
        if not lines or not (
            status := re.fullmatch(
                r"MAC Notification Feature is (.+) on the switch", lines[0].strip()
            )
        ):
            raise ValueError(f"Missing notification feature status: {lines[:1]}")
        interfaces: dict[str, NotificationTraps] = {}
        header = ("Interface", "MAC Added Trap", "MAC Removed Trap")
        for row in port_rows(lines[1:], header, _ROW):
            fields = columns(
                row[0],
                [row[2], row[3]],
                {"mac_added_trap": str, "mac_removed_trap": str},
            )
            interfaces[interface_key(row, interfaces)] = cast(NotificationTraps, fields)
        if not interfaces:
            raise ValueError("Missing MAC notification interfaces")
        result = ShowMacAddressTableNotificationChangeInterfaceResult(
            interfaces=interfaces
        )
        if present(status[1]):
            result["notification_feature"] = status[1]
        return result
