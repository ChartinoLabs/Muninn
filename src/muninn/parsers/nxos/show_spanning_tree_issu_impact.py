"""Parse NX-OS 'show spanning-tree issu-impact' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import aligned_cells, insert, placeholder
from muninn.parsers.nxos._fields import interface_name, table_lines
from muninn.patterns import SEPARATOR_DASH_SPACE_RE
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc, VlanId
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_spanning_tree_issu_impact import (
        ShowSpanningTreeIssuImpactResultWithNulls,
    )


CriterionNumber = Annotated[str, SchemaDoc("ISSU criterion number.")]
TreeInstance = Annotated[str, SchemaDoc("Spanning-tree instance number.")]


class Criterion(TypedDict):
    """One listed requirement with any reported outcome."""

    description: str
    finding: NotRequired[str]
    status: NotRequired[str]


class PortState(TypedDict, total=False):
    """Non-edge port role and status."""

    role: str
    status: str
    tree_type: str


class ShowSpanningTreeIssuImpactResult(TypedDict):
    """ISSU checks and non-edge ports by interface, VLAN, and instance."""

    criteria: dict[CriterionNumber, Criterion]
    non_edge_ports: NotRequired[
        dict[InterfaceName, dict[VlanId, dict[TreeInstance, PortState]]]
    ]
    decision: NotRequired[str]


_HEADINGS = {
    "For ISSU to Proceed, Check the Following Criteria :",
    "Following are the statistics on this switch",
    "List of all the Non-Edge Ports",
}
_FINDING = re.compile(
    r"No (?:Active (Topology change)|Ports with (BA) Enabled|"
    r"(Non Edge Designated Forwarding port)s) Found!",
    re.I,
)


def _port(
    result: ShowSpanningTreeIssuImpactResult, line: str, positions: tuple[int, ...]
) -> None:
    match = re.fullmatch(r"(\S+)\s+(\d+)\s+(.+?)\s+(\d+)", line)
    if not match or not positions:
        raise ValueError(f"Invalid ISSU row: {line}")
    port, vlan, _, instance = match.groups()
    role, status, tree_type = aligned_cells(
        line[: match.end(3)], positions, skip=match.end(2)
    )
    vlans = result.setdefault("non_edge_ports", {}).setdefault(
        interface_name(port, line), {}
    )
    entry: PortState = {}
    if not placeholder(role):
        entry["role"] = role
    if not placeholder(status):
        entry["status"] = status
    if not placeholder(tree_type):
        entry["tree_type"] = tree_type
    insert(vlans.setdefault(vlan, {}), instance, entry, line)


def _finding(criteria: dict[str, Criterion], match: re.Match[str]) -> None:
    # An outcome may be absent. Match the subject printed in both lines.
    subject = next(group for group in match.groups() if group)
    entries = [
        entry
        for entry in criteria.values()
        if subject.lower() in entry["description"].lower()
    ]
    if len(entries) != 1 or "finding" in entries[0]:
        raise ValueError(f"Unexpected ISSU finding: {match[0]}")
    entries[0]["finding"] = match[0]


def _outcome(criteria: dict[str, Criterion], line: str) -> None:
    match = re.fullmatch(r"Criteria (\d+) (.+?)\s*!!", line)
    if not match or match[1] not in criteria:
        raise ValueError(f"Unexpected ISSU criterion: {line}")
    entry = criteria[match[1]]
    if "status" in entry:
        raise ValueError(f"Duplicate criterion result: {line}")
    if not placeholder(match[2]):
        entry["status"] = match[2]


@register(OS.CISCO_NXOS, "show spanning-tree issu-impact")
class ShowSpanningTreeIssuImpactParser(
    BaseParser[
        ShowSpanningTreeIssuImpactResult, "ShowSpanningTreeIssuImpactResultWithNulls"
    ]
):
    """Parse 'show spanning-tree issu-impact'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.STP, ParserTag.SWITCHING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSpanningTreeIssuImpactResult:
        """Read the CLI output."""
        criteria: dict[str, Criterion] = {}
        result: ShowSpanningTreeIssuImpactResult = {"criteria": criteria}
        positions: tuple[int, ...] = ()
        for line in table_lines(output, "show spanning-tree issu-impact"):
            if " ".join(line.split()) in _HEADINGS or SEPARATOR_DASH_SPACE_RE.fullmatch(
                line
            ):
                continue
            if " ".join(line.split()) == "Port VLAN Role Sts Tree Type Instance":
                positions = tuple(
                    line.index(label) for label in ("Role", "Sts", "Tree")
                )
            elif match := re.fullmatch(r"(\d+)\. (.+)", line):
                insert(criteria, match[1], Criterion(description=match[2]), line)
            elif match := _FINDING.fullmatch(line):
                _finding(criteria, match)
            elif line.startswith("Criteria "):
                _outcome(criteria, line)
            elif line.startswith("ISSU ") and "decision" not in result:
                result["decision"] = line
            else:
                _port(result, line, positions)
        if not criteria:
            raise ValueError("Missing ISSU criteria")
        return result
