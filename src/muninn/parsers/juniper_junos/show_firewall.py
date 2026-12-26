"""Parse Junos 'show firewall' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import unwrap_names
from muninn.parsers.juniper_junos._output import (
    counter_row,
    insert,
    output_lines,
    sections,
    table_rows,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_firewall import ShowFirewallResultWithNulls


FilterName = Annotated[str, SchemaDoc("Firewall filter name.")]
CounterName = Annotated[str, SchemaDoc("Counter or policer name.")]


class TrafficCounts(TypedDict):
    """Traffic matched by a counter or policer."""

    bytes: NotRequired[int]
    packets: NotRequired[int]


class FilterEntry(TypedDict):
    """A filter can appear without any statistics."""

    counters: NotRequired[dict[CounterName, TrafficCounts]]
    policers: NotRequired[dict[CounterName, TrafficCounts]]


class ShowFirewallResult(TypedDict):
    """Counters and policers grouped by firewall filter."""

    filters: dict[FilterName, FilterEntry]


def _read_table(lines: list[str], entry: FilterEntry, heading: str) -> None:
    counts: dict[str, TrafficCounts] = {}
    for line in unwrap_names(table_rows(lines, "Name Bytes Packets")):
        name, values = counter_row(line, lines[0], ("bytes", "packets"))
        insert(counts, name, cast(TrafficCounts, values), line)
    if heading == "Counters:" and "counters" not in entry:
        entry["counters"] = counts
    elif heading == "Policers:" and "policers" not in entry:
        entry["policers"] = counts
    else:
        raise ValueError(f"Unexpected or duplicate table: {heading}")


@register(
    OS.JUNIPER_JUNOS,
    r"show firewall counter filter (?P<filter_name>[^\s|]+) (?P<counter_name>[^\s|]+)",
    doc_template="show firewall counter filter <filter-name> <counter-name>",
)
@register(OS.JUNIPER_JUNOS, "show firewall")
class ShowFirewallParser(BaseParser[ShowFirewallResult, "ShowFirewallResultWithNulls"]):
    """Parse all filters or a named firewall counter."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SECURITY, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFirewallResult:
        """Keep counters and policers separate within each filter."""
        lines = output_lines(
            output, r"show firewall(?: counter filter \S+ \S+)?", indent=True
        )
        filters: dict[str, FilterEntry] = {}
        for header, rows in sections(lines, re.compile(r"Filter:\s+(\S+)")):
            entry = FilterEntry()
            insert(filters, header[1], entry, header[0])
            if rows:
                for heading, table in sections(
                    rows, re.compile(r"Counters:|Policers:")
                ):
                    _read_table(table, entry, heading[0])
        return {"filters": filters}
