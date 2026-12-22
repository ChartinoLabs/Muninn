"""Parse IOS-XR 'show l2route topology'."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_l2route_topology import (
        ShowL2routeTopologyResultWithNulls,
    )

TopologyId = Annotated[str, SchemaDoc("Layer 2 topology ID.")]


class Topology(TypedDict):
    """Topology identified by its numeric ID."""

    name: NotRequired[str]
    type: NotRequired[str]


@register(OS.CISCO_IOSXR, "show l2route topology")
class ShowL2routeTopologyParser(
    BaseParser[dict[TopologyId, Topology], "ShowL2routeTopologyResultWithNulls"]
):
    """Parse l2route topology output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.L2VPN})

    @classmethod
    def parse(cls, output: str) -> dict[TopologyId, Topology]:
        """Extract l2route topology data."""
        rows: dict[str, Topology] = {}
        for raw in output.splitlines():
            line = raw.strip()
            if not re.match(r"^\d+\s", line):
                continue
            topology, name, kind = re.split(r"\s{2,}", line)
            if not topology.isdigit():
                raise ValueError(line)
            entry: Topology = {}
            if name.lower() not in {"-", "none", "n/a"}:
                entry["name"] = name
            if kind.lower() not in {"n/a", "-", "none"}:
                entry["type"] = kind
            if topology in rows:
                raise ValueError(f"Repeated topology {topology}")
            rows[topology] = entry
        if not rows and "Topology ID" not in output:
            raise ValueError("Missing topology table")
        return rows
