"""Parse IOS-XE BQS channel mappings."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import (
    ReportHeader,
    add,
    cli_lines,
    counter_value,
    is_placeholder,
    report_header,
)
from ._security import CELL, Lines, table_fields

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_bqs_mapping import (
        ShowQfpBqsMappingResultWithNulls,
    )


Channel = Annotated[str, SchemaDoc("BQS channel number.")]


class ChannelMapping(TypedDict):
    """Mapping for one channel, including the drain bit when marked."""

    name: NotRequired[str]
    interface: NotRequired[str]
    port: NotRequired[int]
    cfifo: NotRequired[int]
    logical_channel: NotRequired[int]
    drain_mode: NotRequired[bool]


class ShowQfpBqsMappingResult(ReportHeader):
    """Channel assignments in an IPM or OPM table."""

    io_type: str
    channels: dict[Channel, ChannelMapping]


def _cells(lines: Lines, heading: str) -> tuple[re.Match[str], str, list[str]]:
    row = lines.expect(r"\s*(\d+)(\*?)\s+(.+)")
    start = heading.index("Interface")
    tail = row[0][start:]
    name = row[0][row.start(3) : start].strip()
    size = len(heading[start:].split())
    tokens = list(CELL.finditer(row[0], row.start(3)))
    if len(tokens) > size and tokens[-size].start() >= start:
        # Complete rows may overflow the printed column widths.
        name = row[0][row.start(3) : tokens[-size].start()].rstrip()
        tail = row[0][tokens[-size].start() :]
    elif (match := re.fullmatch(r"(.+?)\s{2,}(\S.*)", row[3])) and len(
        CELL.findall(match[2])
    ) == size:
        name, tail = match.groups()
    elif len(row[0]) >= start and not match and lines.next_line.startswith(" " * start):
        # A long name can push the remaining columns onto a new line.
        name = row[3]
        tail = lines.rows.popleft()[start:]
    if not tail and ("CFIFO" in heading or not CELL.fullmatch(name)):
        raise ValueError(f"Incomplete channel mapping: {row[0]}")
    try:
        return row, name, table_fields(tail, heading[start:])
    except ValueError as exc:
        raise ValueError(f"Invalid channel mapping: {row[0]}") from exc


def _mapping(lines: Lines, heading: str) -> tuple[str, ChannelMapping]:
    row, name, (interface, *numbers) = _cells(lines, heading)
    mapping = ChannelMapping()
    if name and not is_placeholder(name):
        mapping["name"] = name
    if row[2]:
        mapping["drain_mode"] = True
    if not is_placeholder(interface):
        mapping["interface"] = canonical_interface_name(interface, os=OS.CISCO_IOSXE)
    values = [counter_value(n, row[0]) for n in numbers]
    if len(values) == 1:
        if values[0] is not None:
            mapping["logical_channel"] = values[0]
    else:
        if values[0] is not None:
            mapping["port"] = values[0]
        if values[1] is not None:
            mapping["cfifo"] = values[1]
    return row[1], mapping


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp (?P<status>\w+) bqs (?P<slot>\d+) ipm mapping",
    doc_template="show platform hardware qfp <status> bqs <slot> ipm mapping",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp (?P<status>\w+) bqs (?P<slot>\d+) opm mapping",
    doc_template="show platform hardware qfp <status> bqs <slot> opm mapping",
)
class ShowQfpBqsMappingParser(
    BaseParser[ShowQfpBqsMappingResult, "ShowQfpBqsMappingResultWithNulls"]
):
    """Parse BQS channel mappings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.QOS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpBqsMappingResult:
        """Read BQS channel mappings."""
        # The OPM capture starts with a lone backslash before the prompt.
        rows = cli_lines(output, aligned=True)
        if rows and rows[0].strip() == "\\":
            rows = cli_lines("\n".join(rows[1:]), aligned=True)
        for i, line in enumerate(rows):
            if line.lstrip().startswith("Chan "):
                break
            rows[i] = line.lstrip()
        header = report_header(rows)
        lines = Lines.from_rows(rows)
        title = lines.expect(r"BQS (\S+) Channel Mapping")
        columns = lines.expect(
            r"\s*Chan\s+Name\s+Interface\s+(LogicalChannel|Port\s+CFIFO)"
        )
        channels: dict[str, ChannelMapping] = {}
        while lines.rows and not lines.next_line.lstrip().startswith("*"):
            line = lines.next_line
            key, entry = _mapping(lines, columns[0])
            add(channels, key, entry, line)
        lines.take(r"\s*\* - indicates the drain mode bit is set for this channel")
        lines.finish()
        if not channels:
            raise ValueError("Missing BQS channel mappings")
        return ShowQfpBqsMappingResult(**header, io_type=title[1], channels=channels)
