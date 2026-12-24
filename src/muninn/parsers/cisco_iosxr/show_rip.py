"""Parse IOS-XR show rip [vrf <vrf>]."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import Lines, check_new, placeholder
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


_UPDATE = re.compile(r"Update:\s+(\d+) seconds \((\d+) seconds until next update\)")
_TEXT = {
    "Active",
    "Added to socket",
    "Out-of-memory state",
    "Auto summarize",
    "Broadcast for V2",
    "Packet source validation",
    "NSF",
}


def _setting(label: str, value: str) -> dict[str, str | int]:
    key = label.lower().replace("-", "_").replace(" ", "_")
    if label in _TEXT:
        return {key: value}
    if label in {"Version", "Default metric", "Maximum paths"}:
        return {key: int(value)}
    if label in {"Invalid", "Holddown", "Flush"}:
        return {key + "_seconds": int(value.removesuffix(" seconds"))}
    if label == "Timers" and (timer := _UPDATE.fullmatch(value)):
        return {"update_seconds": int(timer[1]), "next_update_seconds": int(timer[2])}
    return {}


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
            if value.strip().lower() not in {"", "none", "n/a", "-", "not set"}:
                fields.update(_setting(label, value.strip()))
        if not fields:
            raise ValueError("Missing RIP settings")
        return cast(Result, fields)


@register(
    OS.CISCO_IOSXR,
    r"show rip ipv6(?: vrf (?P<vrf>\S+))?",
    doc_template="show rip ipv6 [vrf <vrf>]",
)
class ShowRipIpv6Parser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rip ipv6 [vrf <vrf>]."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Read RIPng output."""
        lines = Lines(output)
        lines.require("RIP config:")
        fields: dict[str, str | int] = {}
        while lines.line:
            row = lines.require(r"([^:]+):\s+(.+)")
            label, value = row.groups()
            if placeholder(value):
                continue
            try:
                setting = _setting(label, value)
            except ValueError as exc:
                raise ValueError(row[0]) from exc
            if not setting:
                raise ValueError(row[0])
            for key in setting:
                check_new(fields, key, row[0])
            fields.update(setting)
        if not fields:
            raise ValueError("Missing RIP settings")
        return cast(Result, fields)
