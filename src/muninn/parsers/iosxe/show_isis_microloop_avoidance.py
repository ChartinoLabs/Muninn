"""Parse IOS-XE show isis ipv6 microloop-avoidance output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks, cli_lines, reported
from muninn.parsers.iosxe._isis import aligned_row
from muninn.parsers.iosxe._ospf import PLACEHOLDER
from muninn.registry import register
from muninn.schema import IsisInstance, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_microloop_avoidance import (
        ShowIsisMicroloopAvoidanceResultWithNulls,
    )


Algorithm = Annotated[str, SchemaDoc("IS-IS algorithm number.")]


class AlgorithmEntry(TypedDict, total=False):
    """Microloop avoidance state and per-level running status."""

    state: str
    delay: int | str
    running_l1: bool | str
    running_l2: bool | str


class ShowIsisMicroloopAvoidanceResult(TypedDict):
    """Algorithms grouped by IS-IS tag."""

    tags: dict[IsisInstance, dict[Algorithm, AlgorithmEntry]]


_ROW = re.compile(
    rf"(\d+)\s+(\S+)\s+(\S+)\s+(?:{PLACEHOLDER}|((?i:n/a)|[^/\s]+)/(\S+))"
)


def _algorithms(lines: list[str]) -> dict[str, AlgorithmEntry]:
    if not lines or " ".join(lines[0].split()) != "Algo State Delay Running(L1/L2)":
        raise ValueError(f"Invalid microloop table: {lines[:1]}")
    algorithms: dict = {}
    columns = [lines[0].index(key) for key in ("Algo", "State", "Delay", "Running")]
    for line in lines[1:]:
        match = _ROW.fullmatch(line) or _ROW.fullmatch(aligned_row(line, _ROW, columns))
        if not match:
            raise ValueError(f"Invalid microloop row: {line}")
        entry: dict = {}
        if reported(match[2]):
            entry["state"] = match[2]
        if reported(match[3]):
            entry["delay"] = int(match[3]) if match[3].isdecimal() else match[3]
        for level, value in (("running_l1", match[4]), ("running_l2", match[5])):
            if reported(value):
                entry[level] = {"TRUE": True, "FALSE": False}.get(value.upper(), value)
        add(algorithms, match[1], entry, line)
    return algorithms


@register(
    OS.CISCO_IOSXE,
    r"show isis microloop-avoidance flex-algo (?P<flex_id>\d+)",
    doc_template="show isis microloop-avoidance flex-algo <flex-id>",
)
@register(OS.CISCO_IOSXE, "show isis ipv6 microloop-avoidance")
class ShowIsisMicroloopAvoidanceParser(
    BaseParser[
        ShowIsisMicroloopAvoidanceResult, "ShowIsisMicroloopAvoidanceResultWithNulls"
    ]
):
    """Parse show isis ipv6 microloop-avoidance."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisMicroloopAvoidanceResult:
        """Read the reported isis ipv6 microloop-avoidance data."""
        result = ShowIsisMicroloopAvoidanceResult(tags={})
        for tag, lines in blocks(cli_lines(output), r"Tag:\s*(\S+)"):
            add(result["tags"], tag[1], _algorithms(lines), tag[0])
        if not result["tags"]:
            raise ValueError("Missing IS-IS tags")
        return result
