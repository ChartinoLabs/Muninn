"""Parse IOS-XE show isis node locators output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._isis import (
    NUMBER,
    TAG,
    Level,
    SystemId,
    fields,
    lines,
    number,
    read_fields,
    sections,
)
from muninn.registry import register
from muninn.schema import IsisInstance, Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_isis_node_locators import (
        ShowIsisNodeLocatorsResultWithNulls,
    )


Topology = Annotated[str, SchemaDoc("Multi-topology label such as MT-2.")]


class LocatorEntry(TypedDict, total=False):
    """Locator, advertising LSP, and end SID information."""

    algorithm: int
    lsp: int
    index: int
    seq: str
    metric: int
    metric_algorithm: int
    end_sid: str
    behavior: str
    flavors: str


class NodeEntry(TypedDict):
    """SRv6 locator cache grouped by topology and prefix."""

    srv6_locator_cache: dict[Topology, dict[Prefix, LocatorEntry]]


class ShowIsisNodeLocatorsResult(TypedDict):
    """Nodes by IS-IS tag and level."""

    tags: dict[IsisInstance, dict[Level, dict[SystemId, NodeEntry]]]


_NODE = re.compile(r"ISIS (level-\d+) node information for (\S+)")
_LOCATOR = rf"\((\S+)\) (\S+/\d+), Algorithm: ({NUMBER})"
_DETAILS = (
    (r"LSP (\d+), Index (\d+), Seq (\S+)", "lsp index seq"),
    (r"Metric: (\d+), Algoritm: (\d+)", "metric metric_algorithm"),
    (r"End SID: (\S+) (\S+) \((.+)\)", "end_sid behavior flavors"),
)


def _locator(header: re.Match[str], lines: list[str]) -> dict:
    entry: dict = {}
    fields(entry, header[0], algorithm=number(header[3]))
    for line in lines:
        if not read_fields(
            entry, line, _DETAILS, strings=("seq", "end_sid", "behavior", "flavors")
        ):
            raise ValueError(f"Invalid locator detail: {line}")
    return entry


def _node(lines: list[str]) -> NodeEntry:
    if not lines or lines[0] != "SRv6 locator cache:":
        raise ValueError(f"Invalid locator cache: {lines[:1]}")
    cache: dict = {}
    for header, body in blocks(lines[1:], _LOCATOR):
        add(
            cache.setdefault(header[1], {}),
            header[2],
            _locator(header, body),
            header[0],
        )
    return NodeEntry(srv6_locator_cache=cache)


@register(OS.CISCO_IOSXE, "show isis node locators")
class ShowIsisNodeLocatorsParser(
    BaseParser[ShowIsisNodeLocatorsResult, "ShowIsisNodeLocatorsResultWithNulls"]
):
    """Parse show isis node locators."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIsisNodeLocatorsResult:
        """Read the reported isis node locators data."""
        result = ShowIsisNodeLocatorsResult(tags={})
        for tag, rows in sections(lines(output), TAG):
            levels = result["tags"].setdefault(tag[1], {})
            for header, body in sections(rows, _NODE):
                add(levels.setdefault(header[1], {}), header[2], _node(body), header[0])
        return result
