"""Parse IOS-XE 'show ip traffic' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_traffic import TrafficResultWithNulls

CounterGroup = Annotated[
    str,
    SchemaDoc("Counter group label in lowercase with words separated by underscores."),
]
CounterName = Annotated[
    str,
    SchemaDoc("Traffic counter name in lowercase with words separated by underscores."),
]
ProtocolName = Annotated[str, SchemaDoc("Protocol name, such as `IP`.")]


class TrafficStats(TypedDict):
    """Protocol counters grouped by section."""

    groups: NotRequired[dict[CounterGroup, dict[CounterName, int]]]
    last_clearing: NotRequired[str]


class TrafficResult(TypedDict):
    """Traffic statistics by protocol."""

    protocols: dict[ProtocolName, TrafficStats]


_HEADER = re.compile(r"(\S+) statistics:( Sent/Received)?")
_GROUP = re.compile(r"(Rcvd|Sent|Opts|Frags|Bcast|Mcast|Drop):\s*(.*)")
_PAIR = re.compile(r"([\w /-]+):\s*(\d+)/(\d+)(.*)")
_SINGLE = re.compile(
    r"(Queue drops|Report VRF mismatch drops|Drop due to input queue full):\s*(.*)"
)


def _counter_key(label: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", label.lower().replace("'", "")).strip("_")


def _counters(text: str, group: dict[str, int]) -> None:
    # Parentheses enclose subcounts. UDP and NHRP print counters without a comma
    # between them, and NHRP prints "Total 0" with the label first.
    text = text.replace(" (", ", ").replace(")", "")
    text = re.sub(r"^Total (\d+)$", r"\1 total", text)
    for part in re.split(r",\s*|\s+(?=\d+ )", text):
        count, label = part.split(maxsplit=1)
        group[_counter_key(label)] = int(count)


def _multicast(line: str, stats: TrafficStats) -> None:
    for part in re.split(r",\s*(?=[A-Za-z])", line):
        m = _PAIR.fullmatch(part)
        if not m:
            raise ValueError(f"Malformed sent/received counters: {part}")
        group = {"sent": int(m[2]), "received": int(m[3])}
        stats.setdefault("groups", {})[_counter_key(m[1])] = group
        if m[4]:
            _counters(m[4].strip(" ,()"), group)


@register(OS.CISCO_IOSXE, "show ip traffic")
class ShowIpTrafficParser(BaseParser[TrafficResult, "TrafficResultWithNulls"]):
    """Parse IP traffic statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> TrafficResult:
        """Track protocol and group across wrapped counter lines."""
        protocols: dict[str, TrafficStats] = {}
        stats: TrafficStats | None = None
        group = None
        paired = False
        for raw in output.splitlines():
            line = raw.strip()
            if m := _HEADER.fullmatch(line):
                stats = {}
                protocols[m[1]] = stats
                paired = bool(m[2])
                group = None
            elif stats is None:
                continue
            elif m := _SINGLE.fullmatch(line):
                stats.setdefault("groups", {})[_counter_key(m[1])] = {
                    "total": int(m[2])
                }
            elif paired and re.match(r"[\w /-]+:\s*\d+/", line):
                _multicast(line, stats)
            elif m := _GROUP.fullmatch(line):
                group = stats.setdefault("groups", {}).setdefault(
                    _counter_key(m[1]), {}
                )
                _counters(m[2], group)
            elif group is not None and raw[:1].isspace() and re.match(r"\d+\s", line):
                _counters(line, group)
            elif line.startswith("Last clearing of OSPF traffic counters "):
                stats["last_clearing"] = line.removeprefix(
                    "Last clearing of OSPF traffic counters "
                )
        if not any(section.get("groups") for section in protocols.values()):
            raise ValueError("No IP traffic counters")
        return {"protocols": protocols}
