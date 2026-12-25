"""Parse IOS-XE 'show chassis' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER, is_unset, output_lines
from muninn.patterns import IPV4_ADDRESS_RE, MAC_ADDRESS, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_chassis import ShowChassisResultWithNulls


ChassisNumber = Annotated[str, SchemaDoc("Chassis number.")]


class ChassisEntry(TypedDict):
    """One chassis in the redundancy pair."""

    role: str
    mac_address: str
    priority: NotRequired[int]
    hw_version: NotRequired[str]
    state: str
    is_active: bool
    ip_address: NotRequired[str]
    rmi_ip_address: NotRequired[str]


class ShowChassisResult(TypedDict):
    """Stack information and members with optional RMI addresses."""

    stack_mac_address: str
    mac_persistency_wait_time: NotRequired[str]
    local_redundancy_port_type: NotRequired[str]
    chassis: dict[ChassisNumber, ChassisEntry]


_MAC = re.compile(
    rf"Chassis/Stack Mac Address\s*:\s*({MAC_ADDRESS}) - Local Mac Address"
)
_HEADER = re.compile(
    r"Chassis#\s+Role\s+Mac Address\s+Priority\s+Version\s+State\s+IP(\s+RMI-IP)?"
)
_ROW = re.compile(
    rf"(\*?)(\d+)\s+(\S+)\s+({MAC_ADDRESS})\s+({NUMBER})"
    r"(?:\s{1,8}(\S+))?\s+(\S+(?: \S+)*)(?:\s{2,}(\S+)(?:\s+(\S+))?)?"
)


def _add_chassis(line: str, members: dict[str, ChassisEntry], rmi: int) -> None:
    match = _ROW.fullmatch(line)
    if not match or (match[9] and not rmi) or match[2] in members:
        raise ValueError(f"Invalid or duplicate chassis: {line}")
    marker, number, role, mac, priority, version, state, ip, rmi_ip = match.groups()
    # A lone address aligned under RMI-IP leaves the primary IP blank.
    if rmi and ip and not rmi_ip and match.start(8) >= rmi - 2:
        ip, rmi_ip = None, ip
    for address in (ip, rmi_ip):
        if address and not is_unset(address) and not IPV4_ADDRESS_RE.fullmatch(address):
            raise ValueError(f"Invalid chassis address: {line}")
    entry = ChassisEntry(
        role=role,
        mac_address=mac,
        state=state,
        is_active=bool(marker),
    )
    if not is_unset(priority):
        entry["priority"] = int(priority)
    if version and not is_unset(version):
        entry["hw_version"] = version
    if ip and not is_unset(ip):
        entry["ip_address"] = ip
    if rmi_ip and not is_unset(rmi_ip):
        entry["rmi_ip_address"] = rmi_ip
    members[number] = entry


@register(OS.CISCO_IOSXE, "show chassis rmi")
@register(OS.CISCO_IOSXE, "show chassis")
class ShowChassisParser(BaseParser[ShowChassisResult, "ShowChassisResultWithNulls"]):
    """Parse 'show chassis' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.REDUNDANCY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowChassisResult:
        """Read the local MAC and the chassis table, including the RMI column."""
        lines = iter(line.strip() for line in output_lines(output, r"chassis(?: rmi)?"))
        first = next(lines, "")
        if not (mac := _MAC.fullmatch(first)):
            raise ValueError(f"Invalid chassis MAC header: {first}")
        result = ShowChassisResult(stack_mac_address=mac[1], chassis={})
        rmi = None
        for line in lines:
            if SEPARATOR_DASH_RE.fullmatch(line) or line.split() == ["H/W", "Current"]:
                continue
            if rmi is not None:
                _add_chassis(line, result["chassis"], rmi)
            elif header := _HEADER.fullmatch(line):
                rmi = line.index("RMI-IP") if header[1] else 0
            else:
                _add_setting(line, result)
        if not result["chassis"]:
            raise ValueError("No chassis entries")
        return result


def _add_setting(line: str, result: ShowChassisResult) -> None:
    label, sep, value = line.partition(":")
    if not sep:
        raise ValueError(f"Invalid chassis setting: {line}")
    value = value.strip()
    if (
        label == "Mac persistency wait time"
        and "mac_persistency_wait_time" not in result
    ):
        if not is_unset(value):
            result["mac_persistency_wait_time"] = value
    elif (
        label == "Local Redundancy Port Type"
        and "local_redundancy_port_type" not in result
    ):
        if not is_unset(value):
            result["local_redundancy_port_type"] = value
    else:
        raise ValueError(f"Invalid or duplicate chassis setting: {line}")
