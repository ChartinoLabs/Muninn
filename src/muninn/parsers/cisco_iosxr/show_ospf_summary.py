"""OSPF summary counts."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._ospf import fields, insert, logical_lines, sections

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_ospf_summary import SummariesWithNulls

SummaryType = Annotated[
    str, SchemaDoc("LSA type from the summary table, such as `Summary Net`.")
]
VrfKey = Annotated[str, SchemaDoc("VRF name or `default` when no VRF name is shown.")]
ProcessId = Annotated[str, SchemaDoc("OSPF process name or number.")]


class Summary(TypedDict, total=False):
    """Process counters."""

    interfaces_up: int
    interfaces: int
    virtual_interfaces_up: int
    sham_link_interfaces_up: int
    adjacent_neighbors: int
    neighbors: int
    areas: int
    lsa_counts: dict[SummaryType, int]


_SUMMARY = {
    "Number of OSPF interfaces up ": r"(?P<interfaces_up>\d+)",
    "Number of OSPF interfaces ": r"(?P<interfaces>\d+)",
    "Number of OSPF virtual interfaces up ": r"(?P<virtual_interfaces_up>\d+)",
    "Number of OSPF sham-link interfaces up ": r"(?P<sham_link_interfaces_up>\d+)",
    "Number of neighbors adjacent ": r"(?P<adjacent_neighbors>\d+)",
    "Number of neighbors ": r"(?P<neighbors>\d+)",
    "Number of areas ": r"(?P<areas>\d+)",
}


class Summaries(TypedDict):
    """Summaries by VRF and process."""

    vrfs: dict[VrfKey, dict[ProcessId, Summary]]


def _counts(entry: Summary, body: list[str]) -> None:
    for line in body:
        if re.fullmatch(r"LSA Type\s+Count", line):
            if "lsa_counts" in entry:
                raise ValueError("Duplicate LSA count table")
            entry["lsa_counts"] = {}
        elif "lsa_counts" in entry:
            name, sep, count = line.partition(":")
            if (
                sep
                and name.endswith((" ", "\t"))
                and re.fullmatch(r"[\w][^#%:]*", name)
            ):
                if count.strip().isdecimal():
                    insert(entry["lsa_counts"], name.rstrip(), int(count))
            elif re.fullmatch(r"[\w /()-]*\w\s{2,}\d+", line):
                raise ValueError(f"Missing LSA count separator: {line}")


def parse_summary(output: str) -> Summaries:
    """Parse counters and the LSA type table."""
    result = Summaries(vrfs={})
    lines = logical_lines(output)
    for header, body in sections(
        lines, "Routing process ", r'Routing process "ospf (\S+?)(?: VRF (\S+))?"'
    ):
        entry = fields(Summary, body, _SUMMARY)
        _counts(entry, body)
        if not entry:
            raise ValueError("Empty OSPF summary")
        insert(result["vrfs"].setdefault(header[2] or "default", {}), header[1], entry)
    if not result["vrfs"]:
        raise ValueError("No OSPF summaries")
    return result


@register(
    OS.CISCO_IOSXR,
    r"show ospf (?P<process_id>(?!database )\S+)(?: vrf (?P<vrf>\S+))? summary",
    doc_template="show ospf <process-id> [vrf <vrf>] summary",
)
class ShowOspfSummaryParser(BaseParser[Summaries, "SummariesWithNulls"]):
    """Parse show ospf summary output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.OSPF, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> Summaries:
        """Return records grouped by routing instance."""
        return parse_summary(output)
