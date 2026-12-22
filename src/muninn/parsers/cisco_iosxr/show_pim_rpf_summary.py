"""Parse IOS-XR `show pim rpf summary`."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._multicast import blocks, labels, present

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pim_rpf_summary import ResultWithNulls

TableName = Annotated[str, SchemaDoc("Routing table name.")]


class Table(TypedDict, total=False):
    """Per-table RPF state."""

    registrations: int
    rib_state: str


class Result(TypedDict):
    """RPF settings and RIB convergence."""

    tables: NotRequired[dict[TableName, Table]]
    isis_mcast_topology: NotRequired[str]
    mofrr_flow_based: NotRequired[str]
    mofrr_rib: NotRequired[str]
    rump_murib: NotRequired[str]
    default_rpf_table: NotRequired[str]
    convergence_timeout: NotRequired[str]
    convergence_time_left: NotRequired[str]
    multipath_rpf_selection: NotRequired[str]


def _settings(output: str) -> Result:
    lines = [line.strip() for line in output.splitlines()]
    fields = labels(lines)
    result: Result = {}
    if "Default RPF Table" in fields:
        result["default_rpf_table"] = fields["Default RPF Table"]
    if "RIB Convergence Timeout Value" in fields:
        result["convergence_timeout"] = fields["RIB Convergence Timeout Value"]
    if "RIB Convergence Time Left" in fields:
        result["convergence_time_left"] = fields["RIB Convergence Time Left"]
    for line in lines:
        if line.startswith("ISIS Mcast Topology "):
            result["isis_mcast_topology"] = line.removeprefix(
                "ISIS Mcast Topology "
            ).strip()
        elif line.startswith("MoFRR Flow-based "):
            result["mofrr_flow_based"] = line.removeprefix("MoFRR Flow-based ").strip()
        elif line.startswith("MoFRR RIB "):
            result["mofrr_rib"] = line.removeprefix("MoFRR RIB ").strip()
        elif line.startswith("RUMP MuRIB "):
            result["rump_murib"] = line.removeprefix("RUMP MuRIB ").strip()
        elif line.startswith("Multipath RPF Selection is "):
            result["multipath_rpf_selection"] = line.removeprefix(
                "Multipath RPF Selection is "
            )
    return result


@register(
    OS.CISCO_IOSXR,
    r"show pim(?: vrf (?P<vrf_name>\S+))?(?: (?P<af>ipv4|ipv6))? rpf summary",
    doc_template="show pim [vrf <vrf-name>] [<af>] rpf summary",
)
class ShowPimRpfSummaryParser(BaseParser[Result, "ResultWithNulls"]):
    """Parse show pim rpf summary."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> Result:
        """Extract pim rpf summary data."""
        result = _settings(output)
        if "PIM RPFs registered with Unicast RIB table" in output:
            result["tables"] = {}
        for match, lines in blocks(
            output, r"Table:\s+(.+)", "Table:", allow_empty=bool(result)
        ):
            table: Table = {}
            for line in lines:
                if line.startswith("PIM RPF Registrations"):
                    _, sep, count = line.partition("=")
                    if not sep:
                        raise ValueError(line)
                    if present(count):
                        table["registrations"] = int(count)
                elif line.startswith("RIB Table "):
                    table["rib_state"] = line.removeprefix("RIB Table ")
            if not table or match[1] in result.setdefault("tables", {}):
                raise ValueError("Empty or duplicate RPF table")
            result["tables"][match[1]] = table
        return result
