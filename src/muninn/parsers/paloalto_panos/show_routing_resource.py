"""Parser for 'show routing resource' on PAN-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import cli_lines, populated
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.paloalto_panos.show_routing_resource import (
        ShowRoutingResourceResultWithNulls,
    )

RouteType = Annotated[str, SchemaDoc("Route type or the All summary.")]


class RouteUsage(TypedDict):
    """Global route count and any configured limit."""

    total: NotRequired[int]
    limit: NotRequired[int]


class RouteTypeUsage(RouteUsage):
    """Resource usage for one route type."""

    active: NotRequired[int]
    address_families: NotRequired[dict[AddressFamily, RouteUsage]]


class ShowRoutingResourceResult(TypedDict):
    """Global route usage by source."""

    routes: dict[RouteType, RouteTypeUsage]


_ROW = re.compile(
    r"(\S+)(?:\s+(\S+))?\s+Routes \((total|active)\):\s+(\S+)"
    r"(?:\s+\(limit\s+([^\s)]+)\))?"
)


def _usage(count: str, limit: str | None) -> RouteUsage:
    usage = RouteUsage()
    if populated(count):
        usage["total"] = int(count)
    if limit and populated(limit):
        usage["limit"] = int(limit)
    return usage


def _add_usage(routes: dict[str, RouteTypeUsage], line: str, active: set[str]) -> None:
    match = _ROW.fullmatch(line)
    if not match:
        raise ValueError(f"Invalid routing resource: {line}")
    source, family, counter, count, limit = match.groups()
    if any(populated(n) and not n.isdecimal() for n in (count, limit) if n):
        raise ValueError(f"Invalid routing resource: {line}")
    if family is None and counter == "total":
        if source in routes:
            raise ValueError(f"Duplicate route total: {line}")
        routes[source] = RouteTypeUsage(**_usage(count, limit))
        return
    if source not in routes:
        raise ValueError(f"Missing route total before: {line}")
    entry = routes[source]
    if family and counter == "total":
        families = entry.setdefault("address_families", {})
        if family in families:
            raise ValueError(f"Duplicate address family: {line}")
        families[family] = _usage(count, limit)
    elif not family and not limit and source not in active:
        active.add(source)
        if populated(count):
            entry["active"] = int(count)
    else:
        raise ValueError(f"Invalid or duplicate route count: {line}")


@register(OS.PALOALTO_PANOS, "show routing resource")
class ShowRoutingResourceParser(
    BaseParser[ShowRoutingResourceResult, "ShowRoutingResourceResultWithNulls"]
):
    """Parse global routing resource usage."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowRoutingResourceResult:
        """Collect totals, active routes, and limits."""
        routes: dict[str, RouteTypeUsage] = {}
        active: set[str] = set()
        for raw in cli_lines(output, cls.command):
            line = raw.strip()
            if line == "GLOBAL ROUTING RESOURCE USAGE:" or re.fullmatch("=+", line):
                continue
            _add_usage(routes, line, active)
        if not routes:
            raise ValueError("No global routing resources found")
        return {"routes": routes}
