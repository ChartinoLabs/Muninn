"""Parse IOS-XE 'show ip policy' output."""

from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import add, interface, lines, present
from muninn.patterns import INTERFACE_NAME_RE
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_policy import ShowIpPolicyResultWithNulls


class Policy(TypedDict):
    """Policy applied to one interface."""

    route_map: NotRequired[str]


class ShowIpPolicyResult(TypedDict):
    """Policy routing configuration by interface."""

    interfaces: dict[InterfaceName, Policy]


def _policies(rows: list[str], column: int) -> Iterator[tuple[str, str]]:
    """A full interface column may touch the map or push it to the next line."""
    index = 0
    while index < len(rows):
        line = rows[index]
        index += 1
        if line.startswith(" " * column):
            raise ValueError(f"Missing policy interface: {line}")
        parts = line.split(maxsplit=1)
        name = parts[0]
        route_map = parts[1] if len(parts) == 2 else ""
        if not route_map and len(line) >= column:
            if not INTERFACE_NAME_RE.fullmatch(name):
                name, route_map = line[:column].strip(), line[column:]
            elif index < len(rows) and rows[index].startswith(" " * column):
                route_map = rows[index].strip()
                index += 1
        if not INTERFACE_NAME_RE.fullmatch(name) or len(route_map.split()) > 1:
            raise ValueError(f"Invalid policy: {line} {route_map}")
        yield name, route_map


@register(OS.CISCO_IOSXE, "show ip policy")
class ShowIpPolicyParser(BaseParser[ShowIpPolicyResult, "ShowIpPolicyResultWithNulls"]):
    """Parse 'show ip policy' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowIpPolicyResult:
        """Read the interface and route map columns."""
        interfaces: dict[str, Policy] = {}
        rows = lines(output.expandtabs(), aligned=True)
        if not rows or " ".join(rows[0].split()) != "Interface Route map":
            raise ValueError(f"Invalid policy heading: {rows[:1]}")
        column = rows[0].index("Route")
        for name, route_map in _policies(rows[1:], column):
            entry = Policy()
            if present(route_map):
                entry["route_map"] = route_map
            add(interfaces, interface(name), entry, name)
        if not interfaces:
            raise ValueError("No policy entries")
        return {"interfaces": interfaces}
