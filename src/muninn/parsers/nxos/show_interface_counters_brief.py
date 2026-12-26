"""Parse NX-OS 'show interface <interface> counters brief' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME, SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._cli import insert
from ._fields import interface_name
from ._multicast import aligned
from ._tables import NUMBER, present, raw_lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_interface_counters_brief import (
        ShowInterfaceCountersBriefResultWithNulls,
    )


Interval = Annotated[str, SchemaDoc("Rate averaging interval in seconds.")]


class Counters(TypedDict, total=False):
    """Average rates in megabytes per second and total frames."""

    input_rate_mb_per_second: float
    input_total_frames: int
    output_rate_mb_per_second: float
    output_total_frames: int


class Port(TypedDict):
    """Counters for each reported averaging interval."""

    intervals: dict[Interval, Counters]


class ShowInterfaceCountersBriefResult(TypedDict):
    """Traffic counters by port."""

    interfaces: dict[InterfaceName, Port]


_HEADERS = {
    "Interface Input Rate (avg) Output Rate (avg)",
    "Rate Total Rate Total Rate averaging",
    "MB/s Frames MB/s Frames interval (seconds)",
}
_RATE = rf"(?:\d+\.\d+|{NUMBER})"
_ROW = re.compile(
    rf"(?:({INTERFACE_NAME}) )?({_RATE}) ({NUMBER}) ({_RATE}) ({NUMBER}) (\d+)"
)


def _counters(row: re.Match[str]) -> Counters:
    result = Counters()
    if present(row[2]):
        result["input_rate_mb_per_second"] = float(row[2])
    if present(row[3]):
        result["input_total_frames"] = int(row[3])
    if present(row[4]):
        result["output_rate_mb_per_second"] = float(row[4])
    if present(row[5]):
        result["output_total_frames"] = int(row[5])
    return result


@register(
    OS.CISCO_NXOS,
    rf"show interface (?P<interface>(?!.*[|]){INTERFACE_ARGUMENT}) counters brief",
    doc_template="show interface <interface> counters brief",
)
class ShowInterfaceCountersBriefParser(
    BaseParser[
        ShowInterfaceCountersBriefResult, "ShowInterfaceCountersBriefResultWithNulls"
    ]
):
    """Parse show interface <interface> counters brief on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowInterfaceCountersBriefResult:
        """Read the CLI output."""
        ports: dict[str, Port] = {}
        port = None
        output = re.sub(
            rf"(?m)^({INTERFACE_NAME})[ \t]*\r?\n([ \t]+)(?=\S)",
            lambda m: m[1].ljust(max(len(m[1]) + 1, len(m[2]))),
            output,
        )
        for raw in raw_lines(output):
            line = " ".join(raw.split())
            if line in _HEADERS or SEPARATOR_DASH_SPACE_RE.fullmatch(line):
                continue
            if not (row := _ROW.fullmatch(line)):
                cells = aligned(raw, (0, 18, 27, 38, 47, 60), r"(?i:not set)|\S+")
                if not (row := _ROW.fullmatch(cells.removeprefix("- "))):
                    raise ValueError(f"Invalid counter row: {line}")
            if row[1]:
                port = ports.setdefault(interface_name(row[1], line), {"intervals": {}})
            if port is None:
                raise ValueError(f"Missing interface: {line}")
            insert(port["intervals"], row[6], _counters(row), line)
        if not ports:
            raise ValueError("No interface counters")
        return {"interfaces": ports}
