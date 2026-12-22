"""Parse current IOS-XR redundancy roles and standby readiness."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_redundancy import ShowRedundancyResultWithNulls

NodeLocation = Annotated[str, SchemaDoc("Node location.")]


class RedundancyNode(TypedDict):
    """One node's live redundancy state, omitting unreported statuses."""

    role: str
    has_partner: NotRequired[bool]
    partner_node: NotRequired[str]
    partner_role: NotRequired[str]
    standby_ready: NotRequired[bool]
    nsr_ready: NotRequired[bool]


class ShowRedundancyResult(TypedDict):
    """Redundancy sections keyed by the reporting node's location."""

    nodes: dict[NodeLocation, RedundancyNode]


_NODE = re.compile(
    r"(?:This )?[Nn]ode \(?(?P<node>[^ ()]+)\)? is in (?P<role>\S+) role"
)
_PARTNER = re.compile(r"Partner node \((?P<node>[^)]+)\) is in (?P<role>\S+) role")
_NO_PARTNER = re.compile(r"Node (?P<node>\S+) has no valid partner")
_STANDBY = re.compile(
    r"Standby node in \(?(?P<node>[^ ()]+)\)? is "
    r"(?P<negative>not )?(?P<nsr>NSR-)?ready",
    re.IGNORECASE,
)


def _parse_status(line: str, node: str, current: RedundancyNode) -> None:
    """Associate a partner or readiness line with its reporting node."""
    if match := _PARTNER.fullmatch(line):
        current["has_partner"] = True
        current["partner_node"] = match["node"]
        current["partner_role"] = match["role"]
    elif match := _NO_PARTNER.fullmatch(line):
        if match["node"] != node:
            raise ValueError("Unexpected node in no-partner status")
        current["has_partner"] = False
    elif match := _STANDBY.fullmatch(line):
        if match["node"] not in (node, current.get("partner_node")):
            raise ValueError("Unexpected standby node in readiness status")
        ready = match["negative"] is None
        if match["nsr"]:
            current["nsr_ready"] = ready
        else:
            current["standby_ready"] = ready


@register(OS.CISCO_IOSXR, "show redundancy")
class ShowRedundancyParser(
    BaseParser[ShowRedundancyResult, "ShowRedundancyResultWithNulls"]
):
    """Read current state without treating boot history as readiness reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.REDUNDANCY})

    @classmethod
    def parse(cls, output: str) -> ShowRedundancyResult:
        """Parse each node independently, including systems without a partner."""
        return ShowRedundancyResult(nodes=parse_redundancy_nodes(output))


def parse_redundancy_nodes(output: str) -> dict[str, RedundancyNode]:
    """Return each reporting node's role, partner and readiness."""
    nodes: dict[str, RedundancyNode] = {}
    current: RedundancyNode | None = None
    for raw in output.splitlines():
        line = raw.strip()
        if match := _NODE.fullmatch(line):
            node = match["node"]
            if node in nodes:
                raise ValueError(f"Duplicate redundancy node {node}")
            current = RedundancyNode(role=match["role"])
            nodes[node] = current
        elif current is not None:
            _parse_status(line, node, current)

    if not nodes:
        raise ValueError("No redundancy node roles found in output")
    return nodes
