"""Parse IOS-XR show lpts pfib hardware police output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._cli_lines import (
    Lines,
    check_new,
    placeholder,
    without_prompt,
)
from muninn.parsers.cisco_iosxr._system_tables import columns, integers, table_row
from muninn.registry import register
from muninn.schema import NodeLocation, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_lpts_pfib_hardware_police import (
        ShowLptsPfibHardwarePoliceResultWithNulls,
    )


FlowType = Annotated[str, SchemaDoc("LPTS flow type.")]
Npu = Annotated[str, SchemaDoc("Network processing unit number.")]


class Policer(TypedDict, total=False):
    """Hardware policer rate, burst, and packet counts."""

    policer: int
    type: str
    current_rate: int
    burst: int
    accepted: int
    dropped: int


class PoliceNode(TypedDict):
    """Policers by flow type and NPU."""

    flow_types: dict[FlowType, dict[Npu, Policer]]


class ShowLptsPfibHardwarePoliceResult(TypedDict):
    """Hardware policers by node location."""

    nodes: dict[NodeLocation, PoliceNode]


def _node(lines: Lines) -> PoliceNode:
    lines.require("-+")
    lines.require(
        r"FlowType\s+Policer\s+Type\s+Cur\. Rate\s+Burst\s+Accepted\s+Dropped\s+npu"
    )
    rule = lines.require(r"-+(?: +-+){7}")[0]
    starts = [m.start() for m in re.finditer("-+", rule)][1:]
    flows: dict[str, dict[str, Policer]] = {}
    while lines.line and not lines.line.startswith("---"):
        line = table_row(lines, r"\S+")
        fields = line.split()
        if len(fields) < 8:
            fields = columns(line, *starts)
        if len(fields) != 8 or not fields[-1].isdecimal() or " " in fields[0]:
            raise ValueError(line)
        flow, policer, kind, rate, burst, accepted, dropped, npu = fields
        npus = flows.setdefault(flow, {})
        check_new(npus, npu, line)
        entry = cast(
            Policer,
            integers(
                line,
                policer=policer,
                current_rate=rate,
                burst=burst,
                accepted=accepted,
                dropped=dropped,
            ),
        )
        if kind and not placeholder(kind):
            entry["type"] = kind
        npus[npu] = entry
    if not flows:
        raise ValueError("No hardware policers")
    return PoliceNode(flow_types=flows)


@register(OS.CISCO_IOSXR, "show lpts pfib hardware police")
class ShowLptsPfibHardwarePoliceParser(
    BaseParser[
        ShowLptsPfibHardwarePoliceResult, "ShowLptsPfibHardwarePoliceResultWithNulls"
    ]
):
    """Parse show lpts pfib hardware police on IOS-XR."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowLptsPfibHardwarePoliceResult:
        """Return lpts pfib hardware police data from the CLI output."""
        lines = Lines(without_prompt(output))
        nodes: dict[str, PoliceNode] = {}
        while lines.line:
            lines.require("-+")
            header = lines.require(r"Node (\S+):")
            check_new(nodes, header[1], header[0])
            nodes[header[1]] = _node(lines)
        if not nodes:
            raise ValueError("No LPTS nodes")
        return {"nodes": nodes}
