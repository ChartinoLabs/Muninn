"""Parse 'show port-channel database' on NX-OS."""

import re
from typing import TYPE_CHECKING, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines, placeholder
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_port_channel_database import (
        ShowPortChannelDatabaseResultWithNulls,
    )


class Member(TypedDict):
    """Member mode, status, and optional star marker."""

    mode: str
    status: str
    marker: NotRequired[str]


class PortChannel(TypedDict, total=False):
    """Port-channel membership changes and current bundle."""

    last_membership_update: str
    ports_total: int
    ports_up: int
    first_operational_port: str
    age: str
    time_since_last_bundle: str
    last_bundled_member: str
    time_since_last_unbundle: str
    last_unbundled_member: str
    members: dict[InterfaceName, Member]


class ShowPortChannelDatabaseResult(TypedDict):
    """Port-channel database by interface."""

    port_channels: dict[InterfaceName, PortChannel]


_LABELS = {
    "Last membership update": "last_membership_update",
    "First operational port": "first_operational_port",
    "Age of the port-channel": "age",
    "Time since last bundle": "time_since_last_bundle",
    "Last bundled member": "last_bundled_member",
    "Time since last unbundle": "time_since_last_unbundle",
    "Last unbundled member": "last_unbundled_member",
}
_MEMBER = re.compile(
    rf"(?:Ports:\s+)?({INTERFACE_NAME})\s+\[([^]]+)\]\s+\[([^]]+)\](?:\s+(\*))?"
)


def _detail(channel: dict[str, Any], line: str) -> None:
    label, _, value = line.partition(" is ")
    if label in _LABELS and value:
        if placeholder(value):
            return
        key = _LABELS[label]
        if key.endswith(("_port", "_member")):
            value = canonical_interface_name(value, os=OS.CISCO_NXOS)
        insert(channel, key, value, line)
    elif match := re.fullmatch(r"(\S+) ports in total, (\S+) ports up", line):
        for key, count in counts(
            ("ports_total", "ports_up"), list(match.groups()), line
        ).items():
            insert(channel, key, count, line)
    elif match := _MEMBER.fullmatch(line):
        name = canonical_interface_name(match[1], os=OS.CISCO_NXOS)
        member = Member(mode=match[2].strip(), status=match[3].strip())
        if match[4]:
            member["marker"] = match[4]
        insert(channel.setdefault("members", {}), name, member, line)
    else:
        raise ValueError(f"Invalid port-channel row: {line}")


@register(OS.CISCO_NXOS, "show port-channel database")
class ShowPortChannelDatabaseParser(
    BaseParser[ShowPortChannelDatabaseResult, "ShowPortChannelDatabaseResultWithNulls"]
):
    """Read port-channel history and operational members."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.LAG, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPortChannelDatabaseResult:
        """Parse 'show port-channel database' output."""
        channels: dict[str, PortChannel] = {}
        entry: dict[str, Any] | None = None
        for line in lines(output, "show port-channel database"):
            if re.fullmatch(r"port-channel\d+", line, re.I):
                name = canonical_interface_name(line, os=OS.CISCO_NXOS)
                entry = {}
                insert(channels, name, cast(PortChannel, entry), line)
            elif entry is not None:
                _detail(entry, line)
            else:
                raise ValueError(f"Expected port-channel: {line}")
        if not channels:
            raise ValueError("No port-channels")
        return ShowPortChannelDatabaseResult(port_channels=channels)
