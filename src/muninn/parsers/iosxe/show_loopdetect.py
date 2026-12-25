"""Parse IOS-XE show loopdetect output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._mac_address_table import number
from muninn.parsers.iosxe._switching import reported
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_loopdetect import ShowLoopdetectResultWithNulls


class LoopPort(TypedDict, total=False):
    """Detection timers, target port, and action."""

    interval: int
    elapsed_time: int
    port_to_errdisable: str
    action: str


class ShowLoopdetectResult(TypedDict):
    """Global state and per-port loop detection settings."""

    status: str
    interfaces: NotRequired[dict[InterfaceName, LoopPort]]


def _port(row: str, starts: list[int]) -> LoopPort:
    cells = [
        row[a:b].strip() for a, b in zip(starts, [*starts[1:], len(row)], strict=True)
    ]
    entry = LoopPort()
    if (interval := number(cells[0], row)) is not None:
        entry["interval"] = interval
    if (elapsed := number(cells[1], row)) is not None:
        entry["elapsed_time"] = elapsed
    if reported(cells[2]):
        entry["port_to_errdisable"] = cells[2]
    if reported(cells[3]):
        entry["action"] = cells[3]
    return entry


@register(OS.CISCO_IOSXE, "show loopdetect")
class ShowLoopdetectParser(
    BaseParser[ShowLoopdetectResult, "ShowLoopdetectResultWithNulls"]
):
    """Parse show loopdetect on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowLoopdetectResult:
        """Use the headings to distinguish empty timer and action columns."""
        output = re.sub(
            rf"(?m)^({INTERFACE_NAME})[ \t]*\r?\n[ \t]{{14,}}(?=\S)", r"\1  ", output
        )
        rows = cli_lines(output, aligned=True)
        if not rows or not (
            state := re.fullmatch(r"Loopdetect is (.+)", rows[0].strip())
        ):
            raise ValueError(f"Invalid loopdetect status: {rows[:1]}")
        result = ShowLoopdetectResult(status=state[1])
        if len(rows) == 1:
            return result
        if (
            " ".join(rows[1].split())
            != "Interface Interval Elapsed-Time Port-to-Errdisbale ACTION"
        ):
            raise ValueError(f"Invalid loopdetect heading: {rows[1]}")
        starts = [m.start() for m in re.finditer(r"\S+", rows[1])][1:]
        interfaces: dict[str, LoopPort] = {}
        for line in rows[2:]:
            if re.fullmatch(r"[- ]+", line):
                continue
            match = re.match(rf"\s*({INTERFACE_NAME})(?=\s|$)", line)
            if not match or line[match.end() : starts[0]].strip():
                raise ValueError(f"Invalid loopdetect row: {line}")
            name = canonical_interface_name(match[1], os=OS.CISCO_IOSXE)
            shift = max(0, match.end() + 1 - starts[0])
            add(interfaces, name, _port(line, [s + shift for s in starts]), line)
        if not interfaces:
            raise ValueError("Missing loopdetect interfaces")
        result["interfaces"] = interfaces
        return result
