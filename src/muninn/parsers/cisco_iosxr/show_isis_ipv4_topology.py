"""Parse IOS-XR show isis ipv4 topology, including families without levels."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import AddressFamily, InterfaceName, IsisInstance
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli_lines import check_new, placeholder
from ._igp_lines import NUMBER, Lines
from .show_isis_topology import SystemName
from .show_isis_topology_summary import LevelNumber

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_ipv4_topology import ResultWithNulls


class Path(TypedDict, total=False):
    """One forwarding path."""

    metric: int
    next_hop: str
    snpa: str


class System(TypedDict, total=False):
    """Local system marker or remote paths by outgoing interface."""

    is_local: bool
    paths: dict[InterfaceName, Path]


class Result(TypedDict):
    """Systems by IS-IS instance, address family, and level."""

    instances: dict[
        IsisInstance, dict[AddressFamily, dict[LevelNumber, dict[SystemName, System]]]
    ]


def _systems(lines: Lines) -> dict[str, System]:
    lines.require(r"System\s+Id\s+Metric\s+Next-Hop\s+Interface\s+SNPA")
    systems: dict[str, System] = {}
    while lines.line and not lines.line.startswith(("IS-IS ", "No IS-IS ")):
        if local := lines.take(r"(\S+)\s+--"):
            check_new(systems, local[1], local[0])
            systems[local[1]] = System(is_local=True)
            continue
        row = lines.require(
            rf"(\S+)\s+{NUMBER}\s+(\S+)\s+({INTERFACE_NAME})(?:\s+(\S+))?"
        )
        system = systems.setdefault(row[1], System())
        if "is_local" in system:
            raise ValueError(row[0])
        paths = system.setdefault("paths", {})
        interface = canonical_interface_name(row[4], os=OS.CISCO_IOSXR)
        check_new(paths, interface, row[0])
        path = paths[interface] = Path()
        if row[2].isdecimal():
            path["metric"] = int(row[2])
        if not placeholder(row[3]):
            path["next_hop"] = row[3]
        if row[5] and not placeholder(row[5]):
            path["snpa"] = row[5]
    if not systems:
        raise ValueError(lines.line or "Missing IS-IS systems")
    return systems


@register(OS.CISCO_IOSXR, "show isis ipv4 topology")
class ShowIsisIpv4TopologyParser(BaseParser[Result, "ResultWithNulls"]):
    """Read IPv4 topology tables without changing the released all-family parser."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ISIS, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Read every instance, including explicit empty level sets."""
        # Long system IDs can occupy their own line above the metric.
        output = re.sub(
            rf"(?m)^([ \t]*\S{{16,}})[ \t]*\r?\n[ \t]+(?={NUMBER}\s)", r"\1 ", output
        )
        lines = Lines(output)
        result = Result(instances={})
        while lines.line:
            if empty := lines.take(r"No IS-IS (\S+) (.+) levels found"):
                families = result["instances"].setdefault(empty[1], {})
                check_new(families, empty[2], empty[0])
                families[empty[2]] = {}
                continue
            m = lines.require(r"IS-IS (\S+) paths to (.+) \(Level-(\d+)\) routers")
            families = result["instances"].setdefault(m[1], {})
            if m[2] in families and not families[m[2]]:
                raise ValueError(m[0])
            levels = families.setdefault(m[2], {})
            check_new(levels, m[3], m[0])
            levels[m[3]] = _systems(lines)
        if not result["instances"]:
            raise ValueError("Missing IS-IS topology")
        return result
