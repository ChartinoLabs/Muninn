"""Parse IOS-XR show ospf segment-routing prefix-sid-map."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import OspfProcessId, Prefix
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._igp_lines import NUMBER, Lines, numbers

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospf_segment_routing_prefix_sid_map import (
        ResultWithNulls,
    )


class Mapping(TypedDict, total=False):
    """A range of prefix SIDs."""

    sid_index: int
    range: int
    flags: str


class Policy(TypedDict):
    """SRMS policy and printed mapping count."""

    policy: str
    prefixes: dict[Prefix, Mapping]
    mapping_count: int


class Result(TypedDict):
    """Policies by OSPF process."""

    processes: dict[OspfProcessId, Policy]


def _mapping(line: str, columns: str) -> Mapping:
    # Values in the captures begin one character to the right of the headings.
    sid, size, flags = (
        columns.index(label) for label in ("SID Index", "Range", "Flags")
    )
    # Use the column positions even when a flag looks like a number.
    if len(line[:sid].split()) == 1:
        index, span, value = (
            line[sid:size].strip(),
            line[size:flags].strip(),
            line[flags:].strip(),
        )
        for column in (index, span):
            if column and not re.fullmatch(NUMBER, column):
                raise ValueError(line)
    elif row := re.fullmatch(rf"{IPV4_PREFIX}\s+{NUMBER}\s+{NUMBER}(?:\s+(.+))?", line):
        index, span, value = row.groups()
    else:
        raise ValueError(line)
    mapping = Mapping(**numbers(sid_index=index, range=span))
    if value and not placeholder(value):
        mapping["flags"] = value
    return mapping


@register(
    OS.CISCO_IOSXR,
    r"show ospf segment-routing prefix-sid-map (?P<policy>active-policy|backup-policy)",
    doc_template="show ospf segment-routing prefix-sid-map <policy>",
)
class ShowOspfSegmentRoutingPrefixSidMapParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show ospf segment-routing prefix-sid-map output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.MPLS}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        result = Result(processes={})
        while lines.line:
            header = lines.require(r"SRMS (.+) policy for Process ID (\S+)")
            check_new(result["processes"], header[2], header[0])
            columns = lines.require(r"Prefix\s+SID Index\s+Range\s+Flags")[0]
            prefixes: dict[str, Mapping] = {}
            while row := lines.take(rf"({IPV4_PREFIX})(?:\s+.*)?"):
                check_new(prefixes, row[1], row[0])
                prefixes[row[1]] = _mapping(row[0], columns)
            total = lines.require(r"Number of mapping entries:\s*(\d+)")
            result["processes"][header[2]] = Policy(
                policy=header[1], prefixes=prefixes, mapping_count=int(total[1])
            )
        if not result["processes"]:
            raise ValueError("Missing SRMS policy")
        return result
