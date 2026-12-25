"""Parse IOS-XR show pce ipv4 prefix."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, placeholder
from ._igp_lines import Lines

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_pce_ipv4_prefix import ResultWithNulls


RouterId = Annotated[str, SchemaDoc("TE router ID of the PCE node.")]
SystemId = Annotated[str, SchemaDoc("IS-IS system ID.")]
Level = Annotated[str, SchemaDoc("IS-IS level, such as level-1.")]
AsNumber = Annotated[str, SchemaDoc("Autonomous system number.")]


class LevelEntry(TypedDict, total=False):
    """Domain IDs grouped by autonomous system when printed."""

    domain_ids: dict[AsNumber, list[str]]


class Node(TypedDict):
    """Router, IS-IS identifiers, and advertisements of a PCE node."""

    node_number: int
    host_name: NotRequired[str]
    isis_systems: NotRequired[dict[SystemId, dict[Level, LevelEntry]]]
    advertised_prefixes: NotRequired[list[str]]


class Result(TypedDict):
    """PCE prefix database by TE router ID."""

    nodes: dict[RouterId, Node]


def _systems(lines: Lines, node: Node) -> None:
    while row := lines.take(
        r"ISIS system ID: (\S+) (\S+)(?: ASN: (\S+) domain ID: (\S+))?"
    ):
        levels = node.setdefault("isis_systems", {}).setdefault(row[1], {})
        if row[3] and placeholder(row[3]) and not placeholder(row[4]):
            raise ValueError(row[0])
        if not row[3] or placeholder(row[3]):
            check_new(levels, row[2], row[0])
            levels[row[2]] = LevelEntry()
        else:
            if row[2] in levels and not levels[row[2]]:
                raise ValueError(row[0])
            level = levels.setdefault(row[2], LevelEntry())
            _add_domain(level, row)


def _add_domain(level: LevelEntry, row: re.Match[str]) -> None:
    systems = level.setdefault("domain_ids", {})
    if row[3] in systems and (not systems[row[3]] or placeholder(row[4])):
        raise ValueError(row[0])
    domains = systems.setdefault(row[3], [])
    if row[4] in domains:
        raise ValueError(row[0])
    if not placeholder(row[4]):
        domains.append(row[4])


@register(OS.CISCO_IOSXR, "show pce ipv4 prefix")
class ShowPceIpv4PrefixParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show pce ipv4 prefix output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.MPLS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        lines = Lines(output)
        lines.require("PCE's prefix database:")
        lines.require("-+")
        result = Result(nodes={})
        while lines.line:
            header = lines.require(r"Node (\d+)")
            router = lines.require(rf"TE router ID: ({IPV4_ADDRESS})")
            check_new(result["nodes"], router[1], router[0])
            node = result["nodes"][router[1]] = Node(node_number=int(header[1]))
            host = lines.take(r"Host name: (.+)")
            if host and not placeholder(host[1]):
                node["host_name"] = host[1]
            _systems(lines, node)
            if lines.take("Advertised Prefixes:"):
                # Separate advertisements can repeat the same address.
                node["advertised_prefixes"] = [lines.require(IPV4_ADDRESS)[0]]
                while address := lines.take(IPV4_ADDRESS):
                    node["advertised_prefixes"].append(address[0])
        if not result["nodes"]:
            raise ValueError("Missing PCE nodes")
        return result
