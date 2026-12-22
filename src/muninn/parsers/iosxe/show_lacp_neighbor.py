"""Parse IOS-XE 'show lacp neighbor' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.patterns import INTERFACE_NAME_RE, MAC_ADDRESS_RE
from muninn.registry import register
from muninn.schema import LocalInterface, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lacp_neighbor import ShowLacpNeighborResultWithNulls


ChannelGroup = Annotated[str, SchemaDoc("EtherChannel group number.")]


class LacpNeighbor(TypedDict):
    """Per-port LACP partner information."""

    flags: NotRequired[str]
    priority: NotRequired[int]
    device_id: NotRequired[str]
    age_seconds: NotRequired[int]
    admin_key: NotRequired[str]
    oper_key: NotRequired[str]
    port_number: NotRequired[str]
    port_state: NotRequired[str]


_GROUP = re.compile(r"Channel group (\d+) neighbors")


def _neighbor(parts: list[str]) -> LacpNeighbor:
    _, flags, priority, device, age, admin, oper, number, state = parts
    entry = LacpNeighbor()
    if not is_placeholder(flags):
        entry["flags"] = flags
    if not is_placeholder(priority):
        entry["priority"] = int(priority)
    if not is_placeholder(device):
        entry["device_id"] = device
    if not is_placeholder(age):
        seconds = re.fullmatch(r"(\d+)s", age)
        if not seconds:
            msg = f"Invalid LACP age: {age}"
            raise ValueError(msg)
        entry["age_seconds"] = int(seconds[1])
    if not is_placeholder(admin):
        entry["admin_key"] = admin
    if not is_placeholder(oper):
        entry["oper_key"] = oper
    if not is_placeholder(number):
        entry["port_number"] = number
    if not is_placeholder(state):
        entry["port_state"] = state
    return entry


class ShowLacpNeighborResult(TypedDict):
    """Parsed lacp neighbor data."""

    channel_groups: dict[ChannelGroup, dict[LocalInterface, LacpNeighbor]]


@register(OS.CISCO_IOSXE, "show lacp neighbor")
class ShowLacpNeighborParser(
    BaseParser[ShowLacpNeighborResult, "ShowLacpNeighborResultWithNulls"]
):
    """Parse 'show lacp neighbor'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowLacpNeighborResult:
        """Extract lacp neighbor data."""
        groups: dict[str, dict[str, LacpNeighbor]] = {}
        group = None
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("Channel group "):
                match = _GROUP.fullmatch(line)
                if not match:
                    msg = f"Invalid channel group: {line}"
                    raise ValueError(msg)
                group = match[1]
                continue
            parts = line.split()
            if parts[:3] == ["Port", "Flags", "Priority"] and group in groups:
                group = None
            if not parts or not INTERFACE_NAME_RE.fullmatch(parts[0]):
                continue
            name = canonical_interface_name(parts[0], os=OS.CISCO_IOSXE)
            if (
                group is None
                or name in groups.get(group, {})
                or len(parts) != 9
                or not (is_placeholder(parts[3]) or MAC_ADDRESS_RE.fullmatch(parts[3]))
            ):
                msg = f"Invalid LACP port row: {line}"
                raise ValueError(msg)
            groups.setdefault(group, {})[name] = _neighbor(parts)
        if not groups:
            msg = "No LACP ports found"
            raise ValueError(msg)
        return {"channel_groups": groups}
