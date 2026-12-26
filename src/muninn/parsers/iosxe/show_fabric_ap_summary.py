"""Parse IOS-XE fabric access point summaries."""

import re
from collections.abc import Iterator
from ipaddress import ip_address
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS, MAC_ADDRESS_RE, SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import CELL, add, counter_value, is_placeholder, system_lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_fabric_ap_summary import (
        ShowFabricApSummaryResultWithNulls,
    )

ApName = Annotated[str, SchemaDoc("Fabric AP name.")]


class FabricAp(TypedDict, total=False):
    """Hardware, location, and registration details for a fabric AP."""

    slots: int
    ap_model: str
    ethernet_mac: str
    radio_mac: str
    location: str
    country: str
    ip_address: str
    state: str


class ShowFabricApSummaryResult(TypedDict):
    """Reported AP count and the visible access points."""

    number_of_fabric_ap: NotRequired[int]
    aps: dict[ApName, FabricAp]


_COLUMNS = (
    "AP Name",
    "Slots",
    "AP Model",
    "Ethernet MAC",
    "Radio MAC",
    "Location",
    "Country",
    "IP Address",
    "State",
)


def _cells(line: str, starts: list[int]) -> list[str]:
    # A name wider than its column can move the remaining fields together.
    if line[starts[1] - 1 : starts[1]].strip() and (
        pair := re.search(rf"{MAC_ADDRESS}\s+{MAC_ADDRESS}", line)
    ):
        offset = pair.start() - starts[3]
        starts = [starts[0], *(i + offset for i in starts[1:])]
    cells = [
        line[a:b].strip() for a, b in zip(starts, [*starts[1:], len(line)], strict=True)
    ]
    # Preserve spaces within a location even when an adjacent column is empty.
    if any(line[i - 1 : i].strip() for i in starts[1:-1]) or any(
        " " in value and not is_placeholder(value) for value in cells[-3:-1]
    ):
        compact = re.split(r"\s{2,}", line.strip())
        if len(compact) == len(_COLUMNS):
            return compact
    # Long IPv6 addresses can extend beyond the State heading.
    if line[starts[-1] - 1 : starts[-1]].strip():
        tail = line[starts[-2] :].split(maxsplit=1)
        cells[-2:] = [tail[0], tail[1] if len(tail) > 1 else ""]
    return cells


def _rows(lines: list[str], starts: list[int]) -> Iterator[tuple[str, list[str]]]:
    rows = iter(lines)
    for line in rows:
        if len(line.split()) != 1:
            yield line, _cells(line, starts)
            continue
        name = line.strip()
        line = next(rows, "")
        if not line or line[: starts[1]].strip():
            raise ValueError(f"Invalid fabric AP row: {name}")
        cells = _cells(line, starts)
        cells[0] = name
        yield line, cells


def _ap(line: str, cells: list[str]) -> tuple[str, FabricAp]:
    name, slots, *values = cells
    if is_placeholder(name) or not any(values):
        raise ValueError(f"Invalid fabric AP row: {line}")
    fields: dict[str, str | int] = {}
    if (count := counter_value(slots, line)) is not None:
        fields["slots"] = count
    for label, value in zip(_COLUMNS[2:], values, strict=True):
        if is_placeholder(value):
            continue
        if label.endswith("MAC") and not MAC_ADDRESS_RE.fullmatch(value):
            raise ValueError(f"Invalid AP MAC address: {line}")
        if label == "IP Address":
            try:
                ip_address(value)
            except ValueError as exc:
                raise ValueError(f"Invalid AP address: {line}") from exc
        if label not in {"State", "Location"} and " " in value:
            raise ValueError(f"Invalid AP column: {line}")
        fields[label.lower().replace(" ", "_")] = value
    return name, cast(FabricAp, fields)


@register(OS.CISCO_IOSXE, "show fabric ap summary")
class ShowFabricApSummaryParser(
    BaseParser[ShowFabricApSummaryResult, "ShowFabricApSummaryResultWithNulls"]
):
    """Parse the fabric AP summary, including an explicit count of zero."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowFabricApSummaryResult:
        """Keep the printed count even if only part of the table was captured."""
        lines = system_lines(output, "show fabric ap summary", aligned=True)
        if not lines or not (
            match := re.fullmatch(
                rf"Number of Fabric AP\s*:\s*({CELL})", lines[0].strip()
            )
        ):
            raise ValueError(f"Missing fabric AP count: {lines[:1]}")
        result = ShowFabricApSummaryResult(aps={})
        count = counter_value(match[1], lines[0])
        if count is not None:
            result["number_of_fabric_ap"] = count
        if count == 0 and len(lines) == 1:
            return result
        if (
            len(lines) < 4
            or " ".join(lines[1].split()) != " ".join(_COLUMNS)
            or not SEPARATOR_DASH_RE.fullmatch(lines[2].strip())
        ):
            raise ValueError(f"Invalid fabric AP table: {lines[1:3]}")
        starts = [lines[1].index(label) for label in _COLUMNS]
        for line, cells in _rows(lines[3:], starts):
            name, ap = _ap(line, cells)
            add(result["aps"], name, ap, line)
        return result
