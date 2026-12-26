"""Parse IOS-XE BP configuration tables."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, cli_lines, is_placeholder, sparse_row
from ._security import NUMBER, PLACEHOLDER, Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_tdl_database_content_bp_config import (  # noqa: E501
        ShowTdlDatabaseBpConfigResultWithNulls,
    )

NodeId = Annotated[str, SchemaDoc("BP node ID.")]


class Node(TypedDict, total=False):
    """Node configuration from a priority or domain table."""

    priority: int
    domain: str
    mode: str
    router_id: str


class ShowTdlDatabaseBpConfigResult(TypedDict):
    """Configuration by node ID."""

    nodes: dict[NodeId, Node]


def domain_row(lines: Lines) -> tuple[str, Node]:
    """Read a domain row, allowing a blank router ID."""
    if lines.rows:
        lines.rows[0] = sparse_row(lines.next_line, (7, 17, 31))
    row = lines.expect(
        rf"(\d+)\s+({PLACEHOLDER}|\S+)\s+({PLACEHOLDER}|\S+)"
        rf"(?:\s+({IPV4_ADDRESS}|{PLACEHOLDER}))?"
    )
    node = Node()
    if not is_placeholder(row[2]):
        node["domain"] = row[2]
    if not is_placeholder(row[3]):
        node["mode"] = row[3]
    if row[4] and not is_placeholder(row[4]):
        node["router_id"] = row[4]
    return row[1], node


@register(
    OS.CISCO_IOSXE,
    r"show platform software tdl-database content bp config "
    r"(?P<mode>\S+)",
    doc_template="show platform software tdl-database content bp config <mode>",
)
class ShowTdlDatabaseBpConfigParser(
    BaseParser[ShowTdlDatabaseBpConfigResult, "ShowTdlDatabaseBpConfigResultWithNulls"]
):
    """Parse BP configuration tables."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.PLATFORM})

    @classmethod
    def parse(cls, output: str) -> ShowTdlDatabaseBpConfigResult:
        """Read BP configuration tables."""
        lines = Lines.from_rows(cli_lines(output))
        priority = lines.take(r"Node\s+Priority")
        if not priority:
            lines.expect(r"Node\s+Domain\s+Mode\s+Router-ID")
        result = ShowTdlDatabaseBpConfigResult(nodes={})
        while lines.rows:
            line = lines.next_line
            if priority:
                row = lines.expect(rf"(\d+)\s+{NUMBER}")
                identifier, node = row[1], Node()
                if row[2]:
                    node["priority"] = int(row[2])
            else:
                identifier, node = domain_row(lines)
            add(result["nodes"], identifier, node, line)
        if not result["nodes"]:
            raise ValueError("Missing BP configuration")
        return result
