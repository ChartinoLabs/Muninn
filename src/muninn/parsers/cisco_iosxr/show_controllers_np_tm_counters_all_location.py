"""Parse IOS-XR NP traffic manager counters for one location."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_np_tm_counters_all_location import (
        ShowControllersNpTmCountersResultWithNulls,
    )

TrafficManager = Annotated[
    str, SchemaDoc("Network processor and traffic manager numbers, such as `NP0 TM0`.")
]


class TmCounters(TypedDict):
    """Transmit and drop counters of one traffic manager."""

    xmt_packets: int
    xmt_bytes: int
    drop_packets: int


class ShowControllersNpTmCountersResult(TypedDict):
    """Traffic managers keyed as ``NP<n> TM<n>``."""

    node: NotRequired[str]
    tms: dict[TrafficManager, TmCounters]


_NODE = re.compile(r"Node: (?P<node>\S+?):?")
_BLOCK = re.compile(r"==== TM Counters \(NP (?P<np>\d+) TM (?P<tm>\d+)\) ====")
_XMT = re.compile(r"xmt paks: (?P<packets>\d+),\s+xmt bytes: (?P<bytes>\d+)")
_FIELDS = ("xmt_packets", "xmt_bytes", "drop_packets")
_DROP = re.compile(r"drop paks: (?P<packets>\d+)")


@register(
    OS.CISCO_IOSXR,
    r"show controllers np tm counters all location (?P<location>\S+)",
)
class ShowControllersNpTmCountersAllLocationParser(
    BaseParser[
        ShowControllersNpTmCountersResult, "ShowControllersNpTmCountersResultWithNulls"
    ],
):
    """Parse each ``TM Counters (NP n TM n)`` block."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowControllersNpTmCountersResult:
        """Parse the node and every traffic manager block."""
        node = None
        blocks: dict[str, dict[str, int]] = {}
        current: dict[str, int] | None = None
        for raw in output.splitlines():
            line = raw.strip()
            if match := _NODE.fullmatch(line):
                node = match["node"]
            elif match := _BLOCK.fullmatch(line):
                current = {}
                blocks[f"NP{match['np']} TM{match['tm']}"] = current
            elif current is None:
                continue
            elif match := _XMT.fullmatch(line):
                current["xmt_packets"] = int(match["packets"])
                current["xmt_bytes"] = int(match["bytes"])
            elif match := _DROP.fullmatch(line):
                current["drop_packets"] = int(match["packets"])
        if not blocks:
            msg = "No TM counter blocks found in output"
            raise ValueError(msg)
        incomplete = [k for k, v in blocks.items() if len(v) != len(_FIELDS)]
        if incomplete:
            msg = f"Incomplete TM counter blocks: {incomplete}"
            raise ValueError(msg)
        tms = {
            key: TmCounters(
                xmt_packets=v["xmt_packets"],
                xmt_bytes=v["xmt_bytes"],
                drop_packets=v["drop_packets"],
            )
            for key, v in blocks.items()
        }
        result = ShowControllersNpTmCountersResult(tms=tms)
        if node is not None:
            result["node"] = node
        return result
