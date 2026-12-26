"""Parse IOS-XR show rcmd node."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.registry import register
from muninn.schema import NodeLocation
from muninn.tags import ParserTag

from ._cli_lines import check_new
from ._igp_lines import MISSING, Lines
from ._rcmd import TIME, heading

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_rcmd_node import ResultWithNulls


class Node(TypedDict):
    """RCMD and operational state of one node."""

    id: str
    type: NotRequired[str]
    rcmd_state: NotRequired[str]
    operational_state: NotRequired[str]
    last_update_time: NotRequired[str]
    forward_reference: NotRequired[str]
    software_state: NotRequired[int | str]
    card_state: NotRequired[int | str]
    diag_mode: NotRequired[int | str]
    redundancy_state: NotRequired[int | str]


class Result(TypedDict):
    """Nodes by location."""

    nodes: dict[NodeLocation, Node]


_STATUS = rf"({MISSING}|[^/\s|]+)"


def _status(node: Node, values: tuple[str, ...]) -> None:
    for key, value in zip(
        ("software_state", "card_state", "diag_mode", "redundancy_state"),
        values,
        strict=True,
    ):
        if populated(value):
            node[key] = int(value) if value.isdecimal() else value


@register(OS.CISCO_IOSXR, "show rcmd node")
class ShowRcmdNodeParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show rcmd node."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        lines.require(r"State\s+- RCMD State / Operational State")
        lines.require(
            r"Status\s+- Fwd-Ref/Software-State/Card-State/Diag-Mode/Red-State"
        )
        heading(lines, "Id.|Name|Type|State|Last Upd Time|Status")
        result = Result(nodes={})
        while lines.line:
            row = lines.require(
                rf"(\d+)\s*\|\s*([^|\s]+)\s*\|\s*([^|\s]+)\s*\|\s*{_STATUS}/{_STATUS}\s*\|\s*"
                rf"({TIME}|{MISSING}|never)\s*\|\s*{_STATUS}" + rf"/{_STATUS}" * 4
            )
            check_new(result["nodes"], row[2], row[0])
            node = result["nodes"][row[2]] = Node(id=row[1])
            for key, value in zip(
                (
                    "type",
                    "rcmd_state",
                    "operational_state",
                    "last_update_time",
                    "forward_reference",
                ),
                row.groups()[2:7],
                strict=True,
            ):
                if populated(value):
                    node[key] = value
            _status(node, row.groups()[7:])
        if not result["nodes"]:
            raise ValueError("Missing RCMD nodes")
        return result
