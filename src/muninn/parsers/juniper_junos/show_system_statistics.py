"""Parse Junos 'show system statistics' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    NUMBER,
    insert,
    match_row,
    output_lines,
    sections,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_system_statistics import (
        ShowSystemStatisticsResultWithNulls,
    )


Protocol = Annotated[str, SchemaDoc("Protocol heading as printed.")]
Label = Annotated[str, SchemaDoc("Counter or histogram label.")]


class Counter(TypedDict):
    """Count and any additional quantity printed in parentheses."""

    value: NotRequired[int]
    bytes: NotRequired[int]
    bytes_duped: NotRequired[int]
    packets_delayed: NotRequired[int]
    drops: NotRequired[int]
    attempts: NotRequired[int]


class ProtocolBlock(TypedDict):
    """One protocol section, including histograms and indented detail rows."""

    counters: dict[Label, list[Counter]]
    groups: NotRequired[dict[Label, dict[Label, Counter]]]


class ShowSystemStatisticsResult(TypedDict):
    """Blocks by protocol, in order where a protocol has several headings."""

    protocols: dict[Protocol, list[ProtocolBlock]]


_COUNTER = re.compile(rf"({NUMBER})\s+(.+)")
_DETAIL = re.compile(
    rf"(.+?)\s*\((?:(?:including|of|for) )?({NUMBER}) "
    r"(bytes(?: duped)?|packets delayed|drops|attempts)\)"
)
_HEADING = re.compile(
    r"(?:Input histogram|Output histogram|Histogram of error messages to be generated"
    r"|histogram by message type|source addresses .+):?",
    re.I,
)


def _counter(line: str) -> tuple[str, Counter]:
    number, label = match_row(_COUNTER, line).groups()
    entry = Counter()
    if populated(number):
        entry["value"] = int(number)
    if detail := _DETAIL.fullmatch(label):
        label = detail[1]
        field = detail[3].replace(" ", "_")
        if populated(detail[2]):
            cast(dict[str, int], entry)[field] = int(detail[2])
    return label, entry


def _in_group(protocol: str, group: str, label: str) -> bool:
    # Junos keeps the following IP6 counters at histogram indentation.
    if group.startswith("source addresses"):
        return label in {"link-locals", "globals"}
    if protocol == "ip6" and group == "Input histogram":
        return " " not in label
    return True


def _block(protocol: str, lines: list[str]) -> ProtocolBlock:
    if not lines:
        raise ValueError(f"Missing counters under {protocol}")
    block = ProtocolBlock(counters={})
    indent = len(lines[0]) - len(lines[0].lstrip())
    group = None
    for raw in lines:
        line = raw.strip()
        if _HEADING.fullmatch(line):
            group = line.removesuffix(":")
            insert(block.setdefault("groups", {}), group, {}, line)
            continue
        label, entry = _counter(line)
        if (
            len(raw) - len(line) > indent
            and group
            and _in_group(protocol, group, label)
        ):
            counts = block.setdefault("groups", {}).setdefault(group, {})
            insert(counts, label, entry, line)
        else:
            # Two TNP labels occur in both directions without a subheading.
            values = block["counters"].setdefault(label, [])
            if values and not (
                protocol == "tnp"
                and label in {"Hello packets dropped", "Fragments dropped"}
            ):
                raise ValueError(f"Duplicate counter: {line}")
            values.append(entry)
            group = label if len(raw) - len(line) == indent else None
    if not all(block.get("groups", {}).values()):
        raise ValueError(f"Empty counter group under {protocol}")
    return block


@register(OS.JUNIPER_JUNOS, "show system statistics no-forwarding")
@register(OS.JUNIPER_JUNOS, "show system statistics")
class ShowSystemStatisticsParser(
    BaseParser[ShowSystemStatisticsResult, "ShowSystemStatisticsResultWithNulls"]
):
    """Parse protocol statistics, including repeated PF_KEY blocks."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowSystemStatisticsResult:
        """Split at protocol headers before interpreting counter indentation."""
        lines = output_lines(
            output, r"show system statistics(?: no-forwarding)?", indent=True
        )
        protocols: dict[str, list[ProtocolBlock]] = {}
        for header, rows in sections(lines, re.compile(r"(\S+):")):
            name = header[1]
            blocks = protocols.setdefault(name, [])
            if blocks and name != "pfkey":
                raise ValueError(f"Duplicate protocol: {header[0]}")
            blocks.append(_block(name, rows))
        return {"protocols": protocols}
