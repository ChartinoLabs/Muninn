"""Parse IOS-XR show rip [vrf <vrf>]."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rip import ResultWithNulls


class Result(TypedDict, total=False):
    """RIP process settings and timers."""

    active: str
    added_to_socket: str
    out_of_memory_state: str
    version: int
    default_metric: int
    maximum_paths: int
    auto_summarize: str
    broadcast_for_v2: str
    packet_source_validation: str
    nsf: str
    update_seconds: int
    next_update_seconds: int
    invalid_seconds: int
    holddown_seconds: int
    flush_seconds: int


_TEXT = {
    "Active",
    "Added to socket",
    "Out-of-memory state",
    "Auto summarize",
    "Broadcast for V2",
    "Packet source validation",
    "NSF",
}


@register(
    OS.CISCO_IOSXR,
    r"show rip(?: vrf (?P<vrf>\S+))?",
    doc_template="show rip [vrf <vrf>]",
)
class ShowRipParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rip [vrf <vrf>]."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        fields: dict[str, str | int] = {}
        for line in map(str.strip, output.splitlines()):
            label, _, value = line.partition(":")
            value = value.strip()
            key = label.lower().replace("-", "_").replace(" ", "_")
            if value.lower() in {"", "none", "n/a", "-", "not set"}:
                continue
            if label in _TEXT:
                fields[key] = value
            elif label in {"Version", "Default metric", "Maximum paths"}:
                fields[key] = int(value)
            elif label in {"Invalid", "Holddown", "Flush"}:
                fields[key + "_seconds"] = int(value.removesuffix(" seconds"))
            elif label == "Timers":
                m = re.fullmatch(
                    r"Update:\s+(\d+) seconds \((\d+) seconds until next update\)",
                    value,
                )
                if m:
                    fields.update(
                        update_seconds=int(m[1]), next_update_seconds=int(m[2])
                    )
        if not fields:
            raise ValueError("Missing RIP settings")
        return cast(Result, fields)
