"""Parse IOS-XE show device-tracking database mac output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fhs import MISSING, NUMBER, present, report_lines
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import IP_ADDRESS, Lines
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, VlanId
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_device_tracking_database_mac import (
        ShowDeviceTrackingDatabaseMacResultWithNulls,
    )

MacAddress = Annotated[str, SchemaDoc("Tracked MAC address.")]
BridgeDomain = Annotated[str, SchemaDoc("Bridge domain ID.")]


class MacEntry(TypedDict):
    """MAC binding and its attached addresses."""

    code: NotRequired[str]
    interface: str
    primary_vlan: NotRequired[int]
    primary_bd: NotRequired[int]
    preference_level: NotRequired[str]
    state: NotRequired[str]
    time_left_seconds: NotRequired[int | str]
    policy: NotRequired[str]
    input_index: NotRequired[int]
    attached_ips: NotRequired[list[str]]


class ShowDeviceTrackingDatabaseMacResult(TypedDict):
    """MAC bindings grouped by the domain in the table heading."""

    vlans: NotRequired[dict[VlanId, dict[MacAddress, MacEntry]]]
    bridge_domains: NotRequired[dict[BridgeDomain, dict[MacAddress, MacEntry]]]


_HEADER = (
    r"MAC\s+Interface\s+(vlan|bd)\s*(\(prim\))?\s+prlvl"
    r"\s+state\s+Time left\s+Policy\s+Input_index"
)
_PREFIX = rf"(?:(\S+)\s+)?({MAC_ADDRESS})\s+({INTERFACE_NAME})"
_ROW = (
    _PREFIX + rf"\s+(\d+)(?:\s*\(\s*({NUMBER})\))?"
    rf"\s+(\S+(?: \S+)*?)\s{{2,}}(\S+)"
    rf"(?:\s+(\d+ s|(?i:never))|\s+{MISSING}(?: s)?)?"
    rf"(?:\s+(?!\d+$)(\S+))?(?:\s+({NUMBER}))?"
)


def _row(lines: Lines, header: str) -> re.Match[str]:
    if port := lines.take(_PREFIX):
        lines.rows.appendleft(port[0] + " " + lines.expect(r".+")[0])
    line = lines.next_line
    # The code column varies in width. Anchor blank fields to the VLAN or BD.
    if prefix := re.match(_PREFIX + r"\s+(\d+)", line):
        origin = header.index("vlan" if "vlan" in header else "bd")
        offset = prefix.start(4) - origin
        for label, following in (("prlvl", "state"), ("state", "Time left")):
            start = offset + header.index(label)
            width = header.index(following) - header.index(label)
            if line[start : start + width] == " " * width:
                line = line[:start] + "-" + line[start + 1 :]
        end = offset + header.index("Input_index")
        start = offset + header.index("Policy")
        if len(lines.rows) > 1 and re.fullmatch(NUMBER, lines.rows[1]):
            if re.search(rf"\s\S{{{end - start},}}$", line):
                line += " " + lines.rows[1]
                del lines.rows[1]
        elif re.fullmatch(r"\S+", line[start:end]) and line[end:].isdecimal():
            line = line[:end] + " " + line[end:]
        state = offset + header.index("state")
        level = offset + header.index("prlvl")
        if len(line) > state and re.fullmatch(r"\S+", line[level : state + 1]):
            line = line[:state] + "  " + line[state:]
        lines.rows[0] = line
    return lines.expect(_ROW)


def _entry(row: re.Match[str], bd: bool, lines: Lines) -> MacEntry:
    code, _, interface, _, primary, level, state, left, policy, index = row.groups()
    entry = MacEntry(interface=canonical_interface_name(interface, os=OS.CISCO_IOSXE))
    if primary and primary.isdecimal():
        if bd:
            entry["primary_bd"] = int(primary)
        else:
            entry["primary_vlan"] = int(primary)
    for key, value in (
        ("code", code),
        ("preference_level", level),
        ("state", state),
        ("policy", policy),
    ):
        if present(value):
            cast(dict[str, str], entry)[key] = value
    if left:
        value = left.removesuffix(" s")
        entry["time_left_seconds"] = int(value) if value.isdecimal() else value
    if index and index.isdecimal():
        entry["input_index"] = int(index)
    while ip := lines.take(rf"Attached IP:\s+({IP_ADDRESS})"):
        entry.setdefault("attached_ips", []).append(ip[1])
    return entry


@register(OS.CISCO_IOSXE, "show device-tracking database mac details")
@register(OS.CISCO_IOSXE, "show device-tracking database mac")
class ShowDeviceTrackingDatabaseMacParser(
    BaseParser[
        ShowDeviceTrackingDatabaseMacResult,
        "ShowDeviceTrackingDatabaseMacResultWithNulls",
    ]
):
    """Parse show device-tracking database mac."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowDeviceTrackingDatabaseMacResult:
        """Read the CLI output."""
        lines = report_lines(output, r"show device-tracking database mac(?: details)?")
        heading = lines.expect(_HEADER)
        bd = heading[1] == "bd"
        domains: dict[str, dict[str, MacEntry]] = {}
        while lines.next_line:
            row = _row(lines, heading[0])
            if bool(heading[2]) != bool(row[5]):
                raise ValueError(f"Unexpected primary domain column: {row[0]}")
            add(domains.setdefault(row[4], {}), row[2], _entry(row, bd, lines), row[0])
        if not domains:
            raise ValueError("Missing MAC bindings")
        return (
            ShowDeviceTrackingDatabaseMacResult(bridge_domains=domains)
            if bd
            else ShowDeviceTrackingDatabaseMacResult(vlans=domains)
        )
