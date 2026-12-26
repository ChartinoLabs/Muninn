"""Parse IOS-XE show device classifier attached output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import NUMBER, ClientMac, Lines, has_value
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_classifier_attached import (
        ShowDeviceClassifierAttachedResultWithNulls,
    )


class AttachedClient(TypedDict):
    """Profile and optional classification details for an attached client."""

    cert: NotRequired[int]
    parent: NotRequired[int]
    proto: NotRequired[str]
    profile_type: NotRequired[str]
    profile_name: NotRequired[str]
    device_name: NotRequired[str]


class ShowDeviceClassifierAttachedResult(TypedDict):
    """Attached clients by port and MAC address."""

    interfaces: dict[InterfaceName, dict[ClientMac, AttachedClient]]


_HEADER = (
    r"MAC_Address\s+Port_Id\s+(Cert Parent Proto ProfileType )?"
    r"Profile Name\s+Device Name"
)
_CLIENT = rf"({MAC_ADDRESS})\s+({INTERFACE_NAME})"
# Relative to Cert, Parent starts at 5, the four Proto flags at 9,
# ProfileType at 16, and Profile Name at 25. Keep padding for blank cells.
_DETAIL = (
    rf"(?:{NUMBER} +?| {{5}})(?:{NUMBER}(?: {{3}}| +?)| {{4}})"
    r"(.{4}|\S+(?: {1,2}\S+)*) {3}(\S.{7} | {9}(?=\S| {29})|\S+ +)(.*)"
)


def _names(entry: AttachedClient, names: str) -> None:
    # Both layouts reserve 28 characters and a space for the profile.
    profile, gap, device = names.partition("  ")
    if not gap and (full := re.fullmatch(r"(.{28}|\S{29,}) (.+)", names)):
        profile, device = full.groups()
    if has_value(profile.strip()):
        entry["profile_name"] = profile.strip()
    if has_value(device.strip()):
        entry["device_name"] = device.strip()


def _client(row: re.Match[str], detail: bool) -> AttachedClient:
    entry = AttachedClient()
    names = row[3]
    if detail:
        fields = re.fullmatch(_DETAIL, names)
        if not fields:
            raise ValueError(f"Invalid classifier details: {row[0]}")
        if fields[1]:
            entry["cert"] = int(fields[1])
        if fields[2]:
            entry["parent"] = int(fields[2])
        if has_value(fields[3].strip()):
            entry["proto"] = fields[3].strip()
        if has_value(fields[4].strip()):
            entry["profile_type"] = fields[4].strip()
        names = fields[5]
    _names(entry, names)
    return entry


@register(OS.CISCO_IOSXE, "show device classifier attached detail")
@register(
    OS.CISCO_IOSXE,
    r"show device classifier attached interface "
    rf"(?P<interface>{INTERFACE_ARGUMENT}) detail",
    doc_template="show device classifier attached interface <interface> detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"show device classifier attached interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show device classifier attached interface <interface>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show device classifier attached mac-address (?P<mac_address>{MAC_ADDRESS})",
    doc_template="show device classifier attached mac-address <mac-address>",
)
class ShowDeviceClassifierAttachedParser(
    BaseParser[
        ShowDeviceClassifierAttachedResult,
        "ShowDeviceClassifierAttachedResultWithNulls",
    ]
):
    """Parse show device classifier attached on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceClassifierAttachedResult:
        """Read the CLI output."""
        lines = Lines(
            output,
            r"show device classifier attached (?:detail|interface .+|mac-address \S+)",
        )
        lines.take("(?:Summary|Detail):")
        header = lines.expect(_HEADER)
        lines.expect("=+")
        result = ShowDeviceClassifierAttachedResult(interfaces={})
        while lines.next_line:
            if wrapped := lines.take(_CLIENT):
                if not lines.next_line or re.match(_CLIENT, lines.next_line):
                    raise ValueError(f"Missing classifier columns: {wrapped[0]}")
                lines.rows.appendleft(f"{wrapped[0]} {lines.rows.popleft()}")
            row = lines.expect(_CLIENT + r" (.+)")
            port = canonical_interface_name(row[2], os=OS.CISCO_IOSXE)
            clients = result["interfaces"].setdefault(port, {})
            add(clients, row[1], _client(row, bool(header[1])), row[0])
        if not result["interfaces"]:
            raise ValueError("Missing classifier entries")
        return result
