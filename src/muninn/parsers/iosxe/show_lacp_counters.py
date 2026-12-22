"""Parse IOS-XE 'show lacp counters' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_placeholder
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lacp_counters import ShowLacpCountersResultWithNulls


ChannelGroup = Annotated[str, SchemaDoc("EtherChannel group number.")]


class LacpCounters(TypedDict):
    """Per-port LACP statistics."""

    lacpdus_sent: NotRequired[int]
    lacpdus_received: NotRequired[int]
    markers_sent: NotRequired[int]
    markers_received: NotRequired[int]
    marker_responses_sent: NotRequired[int]
    marker_responses_received: NotRequired[int]
    lacpdu_errors: NotRequired[int]


_GROUP = re.compile(r"Channel group: (\d+)")


def _counters(parts: list[str]) -> LacpCounters:
    entry = LacpCounters()
    if not is_placeholder(parts[1]):
        entry["lacpdus_sent"] = int(parts[1])
    if not is_placeholder(parts[2]):
        entry["lacpdus_received"] = int(parts[2])
    if not is_placeholder(parts[3]):
        entry["markers_sent"] = int(parts[3])
    if not is_placeholder(parts[4]):
        entry["markers_received"] = int(parts[4])
    if not is_placeholder(parts[5]):
        entry["marker_responses_sent"] = int(parts[5])
    if not is_placeholder(parts[6]):
        entry["marker_responses_received"] = int(parts[6])
    if not is_placeholder(parts[7]):
        entry["lacpdu_errors"] = int(parts[7])
    return entry


class ShowLacpCountersResult(TypedDict):
    """Parsed lacp counters data."""

    channel_groups: dict[ChannelGroup, dict[InterfaceName, LacpCounters]]


@register(OS.CISCO_IOSXE, "show lacp counters")
class ShowLacpCountersParser(
    BaseParser[ShowLacpCountersResult, "ShowLacpCountersResultWithNulls"]
):
    """Parse 'show lacp counters'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.LAG})

    @classmethod
    def parse(cls, output: str) -> ShowLacpCountersResult:
        """Extract lacp counters data."""
        groups: dict[str, dict[str, LacpCounters]] = {}
        group = None
        for line in output.splitlines():
            line = line.strip()
            if line.split()[:3] == ["Port", "Sent", "Recv"]:
                group = None
                continue
            if line.startswith("Channel group:"):
                match = _GROUP.fullmatch(line)
                if not match:
                    msg = f"Invalid channel group: {line}"
                    raise ValueError(msg)
                group = match[1]
                continue
            parts = line.split()
            if not parts or not INTERFACE_NAME_RE.fullmatch(parts[0]):
                continue
            name = canonical_interface_name(parts[0], os=OS.CISCO_IOSXE)

            if (
                group is None
                or name in groups.get(group, {})
                or len(parts) != 8
                or not all(v.isdecimal() or is_placeholder(v) for v in parts[1:])
            ):
                msg = f"Invalid LACP port row: {line}"
                raise ValueError(msg)
            groups.setdefault(group, {})[name] = _counters(parts)
        if not groups:
            msg = "No LACP ports found"
            raise ValueError(msg)
        return {"channel_groups": groups}
