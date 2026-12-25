"""Parse IOS-XE show access-session info output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import ClientMac, Lines, add_client, is_reported
from muninn.patterns import INTERFACE_NAME, MAC_ADDRESS
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_access_session_info import (
        ShowAccessSessionInfoResultWithNulls,
    )


class AccessSession(TypedDict):
    """Session attributes including the three parts of M:D:S."""

    method: NotRequired[str]
    domain: NotRequired[str]
    status: NotRequired[str]
    vlan: NotRequired[str | int]
    ipv4: NotRequired[str]
    policy: NotRequired[str]
    user_role: NotRequired[str]


class ShowAccessSessionInfoResult(TypedDict):
    """Access sessions by interface and MAC address."""

    sessions: dict[InterfaceName, dict[ClientMac, AccessSession]]
    session_count: NotRequired[int]


_ROW = (
    rf"({INTERFACE_NAME})\s*({MAC_ADDRESS})"
    r"(?:\s+([^\s:]*):([^\s:]*):([^\s:]*)| {9})(\s+.*)?"
)


def _attributes(columns: str) -> tuple[str, str, str, str]:
    # Vlan is four characters wide and IPv4 is right aligned in the next 15.
    # The policy can fill all 20 characters, followed by a multiword role.
    fields = re.finditer(r"not (?:set|applicable)\b|\S+", columns, re.I)
    value = next(fields, None)
    vlan = address = policy = ""
    if value and value.start() < 6 and "." not in value[0]:
        vlan = value[0]
        value = next(fields, None)
    if value and value.start() < 22:
        address = value[0]
        value = next(fields, None)
    if value and value.start() < 43:
        policy = value[0]
        value = next(fields, None)
    role = columns[value.start() :] if value else ""
    return vlan, address, policy, role


def _session(row: re.Match[str]) -> AccessSession:
    entry = AccessSession()
    if is_reported(row[3] or ""):
        entry["method"] = row[3]
    if is_reported(row[4] or ""):
        entry["domain"] = row[4]
    if is_reported(row[5] or ""):
        entry["status"] = row[5]
    vlan, address, policy, role = _attributes(row[6] or "")
    if is_reported(vlan) and vlan != "UA":
        entry["vlan"] = int(vlan) if vlan.isdecimal() else vlan
    if is_reported(address) and address != "UA":
        entry["ipv4"] = address
    if is_reported(policy) and policy != "UA":
        entry["policy"] = policy
    if is_reported(role) and role != "UA":
        entry["user_role"] = role
    return entry


@register(
    OS.CISCO_IOSXE,
    r"show access-session info switch (?P<switch>[^\s|]+) r0",
    doc_template="show access-session info switch <switch> r0",
)
@register(OS.CISCO_IOSXE, "show access-session info")
class ShowAccessSessionInfoParser(
    BaseParser[ShowAccessSessionInfoResult, "ShowAccessSessionInfoResultWithNulls"]
):
    """Parse show access-session info on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowAccessSessionInfoResult:
        """Read the CLI output."""
        lines = Lines(output, r"show access-session info(?: switch \S+ r0)?")
        lines.expect(
            r"Interface\s+MAC Address\s+M:D:S\s+Vlan\s+IPv4\s+Policy\s+User-Role"
        )
        lines.expect("-+")
        result = ShowAccessSessionInfoResult(sessions={})
        while row := lines.client(_ROW):
            add_client(result["sessions"], row, _session(row))
        if (count := lines.number(r"Session count\s*=\s*(.+)")) is not None:
            result["session_count"] = count
        lines.finish()
        if not result["sessions"] and result.get("session_count") != 0:
            raise ValueError("No access sessions")
        return result
