"""Parse HP Comware 'display route-policy' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.hp_comware._comware_fields import blocks, insert, lines
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.hp_comware.display_route_policy import (
        DisplayRoutePolicyResultWithNulls,
    )


PolicyName = Annotated[str, SchemaDoc("Route policy name.")]


class Node(TypedDict):
    """Action and ordered clauses of a route policy node."""

    action: str
    if_match: NotRequired[list[str]]
    apply: NotRequired[list[str]]


class DisplayRoutePolicyResult(TypedDict):
    """Configured policy nodes by policy and sequence."""

    route_policies: dict[PolicyName, dict[SequenceNumber, Node]]


_POLICY = re.compile(r"Route-policy:\s*(\S+)")
_NODE = re.compile(r"(\S+)\s*:\s*(\d+)")


@register(OS.HP_COMWARE, "display route-policy")
class DisplayRoutePolicyParser(
    BaseParser[DisplayRoutePolicyResult, "DisplayRoutePolicyResultWithNulls"]
):
    """Parse 'display route-policy'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> DisplayRoutePolicyResult:
        """Parse the output of 'display route-policy'."""
        policies: dict[str, dict[str, Node]] = {}
        for header, rows in blocks(lines(output), _POLICY):
            nodes: dict[str, Node] = {}
            insert(policies, header[1], nodes, header[0])
            for node, clauses in blocks(rows, _NODE):
                entry = Node(action=node[1])
                insert(nodes, node[2], entry, node[0])
                for clause in clauses:
                    kind, _, value = clause.partition(" ")
                    if not value or kind not in ("if-match", "apply"):
                        raise ValueError(f"Invalid policy clause: {clause}")
                    key = "if_match" if kind == "if-match" else "apply"
                    cast(dict, entry).setdefault(key, []).append(value.strip())
        return {"route_policies": policies}
