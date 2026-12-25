"""Parse IOS-XR show shmwin summary [location <location>]."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import NUMBER, Lines, numbers
from ._system_tables import columns, integers, table_row

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_shmwin_summary import ResultWithNulls


WindowName = Annotated[str, SchemaDoc("Shared memory window name.")]
GroupId = Annotated[str, SchemaDoc("Virtual memory group number.")]


class Memory(TypedDict):
    """Virtual memory allocation in MBytes and its address range."""

    size_mb: NotRequired[int]
    range_start: str
    range_end: str


class Window(TypedDict):
    """Window identifiers, counts, and peak usage."""

    id: NotRequired[int]
    group: NotRequired[str]
    users: NotRequired[int]
    writers: NotRequired[int]
    owner: NotRequired[int]
    usage_kb: NotRequired[int]
    peak_kb: NotRequired[int]
    peak_timestamp: NotRequired[str]


class Result(TypedDict):
    """Shared memory usage by window."""

    virtual_memory: Memory
    virtual_memory_groups: NotRequired[dict[GroupId, Memory]]
    windows: dict[WindowName, Window]
    total_usage_mb: NotRequired[int]


def _memory(lines: Lines, group: str = "") -> Memory:
    label = "Virtual Memory" + group
    size = lines.require(rf"{label} size\s*:\s+{NUMBER} MBytes")
    span = lines.require(rf"{label} Range\s*:\s+(0x[\da-fA-F]+) - (0x[\da-fA-F]+)")
    return Memory(**numbers(size_mb=size[1]), range_start=span[1], range_end=span[2])


def _window(lines: Lines, name: str, starts: list[int]) -> Window:
    line = table_row(lines, re.escape(name))
    if not line.startswith(name) or line == name:
        raise ValueError(line)
    # A long name can fill the first column or wrap onto its own line.
    tail = line[len(name) :]
    row = re.fullmatch(
        rf"\s*{NUMBER}\s+(\S+)\s+{NUMBER}\s+{NUMBER}"
        rf"\s+{NUMBER}\s+{NUMBER}\s+{NUMBER}(?:\s+(.+))?",
        tail,
    )
    if row:
        identifier, group, users, writers, owner, usage, peak, timestamp = row.groups()
    else:
        if line[len(name) : starts[0]].strip():
            raise ValueError(line)
        data = tail if len(name) >= starts[0] else line[starts[0] :]
        identifier, group, users, writers, owner, usage, peak, timestamp = columns(
            data, *(start - starts[0] for start in starts[1:])
        )
    window = Window(
        **integers(
            line,
            id=identifier,
            users=users,
            writers=writers,
            owner=owner,
            usage_kb=usage,
            peak_kb=peak,
        )
    )
    if populated(group):
        if len(group.split()) != 1:
            raise ValueError(line)
        window["group"] = group
    if populated(timestamp) and timestamp != "--/--/---- --:--:--":
        if not re.fullmatch(r"\d\d/\d\d/\d{4} \d\d:\d\d:\d\d", timestamp):
            raise ValueError(line)
        window["peak_timestamp"] = timestamp
    return window


_HEADING = r'Data for Window "([^"]+)":'


@register(
    OS.CISCO_IOSXR,
    r"show shmwin summary(?: location (?P<location>\S+))?",
    doc_template="show shmwin summary [location <location>]",
)
class ShowShmwinSummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show shmwin summary [location <location>] output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        lines.require("-+")
        lines.require("Shared memory window summary information")
        lines.require("-+")
        first = lines.require(_HEADING)
        lines.require("-+")
        memory = _memory(lines)
        groups: dict[str, Memory] = {}
        while group := re.match(r"Virtual Memory Group (\d+) ", lines.line):
            check_new(groups, group[1], lines.line)
            groups[group[1]] = _memory(lines, f" Group {group[1]}")
        lines.require(
            r"Window Name\s+ID\s+GRP #Usrs #Wrtrs Ownr "
            r"Usage\(KB\) Peak\(KB\) Peak Timestamp"
        )
        divider = lines.require(r"-+(?:\s+-+){8}")
        starts = [match.start() for match in re.finditer("-+", divider[0])][1:]
        windows = {first[1]: _window(lines, first[1], starts)}
        while header := lines.take(_HEADING):
            check_new(windows, header[1], header[0])
            lines.require("-+")
            windows[header[1]] = _window(lines, header[1], starts)
        lines.require("-+")
        total = lines.require(rf"Total SHMWIN memory usage\s*:\s+{NUMBER} MBytes")
        if lines.line:
            raise ValueError(lines.line)
        result = Result(
            virtual_memory=memory, windows=windows, **numbers(total_usage_mb=total[1])
        )
        if groups:
            result["virtual_memory_groups"] = groups
        return result
