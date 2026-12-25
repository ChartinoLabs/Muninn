"""Parse IOS-XE show device-tracking messages detailed output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import MISSING, NUMBER, present, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_messages_detailed import (
        ShowDeviceTrackingMessagesDetailedResultWithNulls,
    )

Address = Annotated[str, SchemaDoc("Advertised IPv6 address.")]


class Advertisement(TypedDict):
    """Disposition or lifetime of an advertised address."""

    status: NotRequired[str]
    lifetime_hex: NotRequired[str]
    lifetime: NotRequired[int]


class DetailedMessage(TypedDict):
    """One message with its security level and optional advertisements."""

    timestamp: str
    vlan: NotRequired[int]
    interface: str
    security_level: NotRequired[str]
    about_interface: NotRequired[str]
    mac_address: NotRequired[str]
    protocol: str
    message_type: str
    status: NotRequired[str]
    addresses_advertised: NotRequired[int]
    addresses: NotRequired[dict[Address, Advertisement]]


class ShowDeviceTrackingMessagesDetailedResult(TypedDict):
    """Messages in CLI order, including simultaneous events."""

    messages: list[DetailedMessage]


_COMMAND = r"show device-tracking messages detailed (?P<number>\d+)"
_MESSAGE = (
    rf"\[([^\]]+)\] VLAN ({NUMBER}), From ({INTERFACE_NAME}) seclvl \[([^\]]+)\], "
    rf"(?:about ({INTERFACE_NAME}), )?(?:MAC ({MAC_ADDRESS}): )?"
    r"([^:\s]+)::([^,\s]+),(?: (.+))?"
)


def _addresses(lines: Lines) -> dict[str, Advertisement]:
    entries: dict[str, Advertisement] = {}
    while row := lines.take(r"IPv6 addr: ([\da-fA-F:]+), (.+)"):
        entry = Advertisement()
        if row[2].startswith("lifetime:"):
            lifetime = re.fullmatch(
                rf"lifetime: (?:(0x[\da-fA-F]+)==({NUMBER})|{MISSING}),", row[2]
            )
            if not lifetime:
                raise ValueError(f"Malformed lifetime: {row[0]}")
            if lifetime[1]:
                entry["lifetime_hex"] = lifetime[1]
                if lifetime[2].isdecimal():
                    entry["lifetime"] = int(lifetime[2])
        elif present(row[2]):
            entry["status"] = row[2]
        add(entries, row[1], entry, row[0])
    return entries


@register(
    OS.CISCO_IOSXE,
    _COMMAND,
    doc_template="show device-tracking messages detailed <number>",
)
class ShowDeviceTrackingMessagesDetailedParser(
    BaseParser[
        ShowDeviceTrackingMessagesDetailedResult,
        "ShowDeviceTrackingMessagesDetailedResultWithNulls",
    ]
):
    """Parse show device-tracking messages detailed."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingMessagesDetailedResult:
        """Read the CLI output."""
        lines = report_lines(output, _COMMAND)
        messages = []
        while lines.next_line:
            row = lines.expect(_MESSAGE)
            message = DetailedMessage(
                timestamp=row[1],
                interface=canonical_interface_name(row[3], os=OS.CISCO_IOSXE),
                protocol=row[7],
                message_type=row[8],
            )
            if row[2].isdecimal():
                message["vlan"] = int(row[2])
            if present(row[4]):
                message["security_level"] = row[4]
            if row[5]:
                message["about_interface"] = canonical_interface_name(
                    row[5], os=OS.CISCO_IOSXE
                )
            if row[6]:
                message["mac_address"] = row[6]
            if present(row[9]):
                message["status"] = row[9]
            if count := lines.take(rf"({NUMBER}) addresses advertised:"):
                if count[1].isdecimal():
                    message["addresses_advertised"] = int(count[1])
                message["addresses"] = _addresses(lines)
            messages.append(message)
        return ShowDeviceTrackingMessagesDetailedResult(messages=messages)
