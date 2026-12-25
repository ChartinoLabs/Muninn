"""Parse IOS-XE show device-tracking messages output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import NUMBER, present, report_lines
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_messages import (
        ShowDeviceTrackingMessagesResultWithNulls,
    )


class Message(TypedDict):
    """One message with optional source MAC and disposition."""

    timestamp: str
    vlan: NotRequired[int]
    interface: str
    mac_address: NotRequired[str]
    protocol: str
    message_type: str
    address: str
    drop_reason: NotRequired[str]
    status: NotRequired[str]


class ShowDeviceTrackingMessagesResult(TypedDict):
    """Protocol messages in CLI order."""

    messages: list[Message]


@register(OS.CISCO_IOSXE, "show device-tracking messages")
class ShowDeviceTrackingMessagesParser(
    BaseParser[
        ShowDeviceTrackingMessagesResult, "ShowDeviceTrackingMessagesResultWithNulls"
    ]
):
    """Parse show device-tracking messages."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingMessagesResult:
        """Read the CLI output."""
        lines = report_lines(output, cls.command)
        messages = []
        while lines.next_line:
            row = lines.expect(
                rf"\[([^\]]+)\] VLAN ({NUMBER}), From ({INTERFACE_NAME}) "
                rf"(?:MAC ({MAC_ADDRESS}): )?([^:\s]+)::([^,\s]+), ([^,\s]+),(?: (.+))?"
            )
            message = Message(
                timestamp=row[1],
                interface=canonical_interface_name(row[3], os=OS.CISCO_IOSXE),
                protocol=row[5],
                message_type=row[6],
                address=row[7],
            )
            if row[2].isdecimal():
                message["vlan"] = int(row[2])
            if row[4]:
                message["mac_address"] = row[4]
            if present(row[8]):
                label, _, reason = row[8].partition("=")
                if label == "Drop reason":
                    if not reason:
                        raise ValueError(f"Missing drop reason: {row[0]}")
                    if present(reason):
                        message["drop_reason"] = reason
                else:
                    message["status"] = row[8]
            messages.append(message)
        return ShowDeviceTrackingMessagesResult(messages=messages)
