"""Parse NX-OS IGMP host proxy route counts."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import insert, lines
from muninn.parsers.nxos._routing import MISSING, interface_name, present
from muninn.parsers.nxos._tables import NUMBER, blocks
from muninn.patterns import INTERFACE_NAME, IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import GroupAddress, InterfaceName, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_igmp_internal_host_proxy_sg_cache import (
        ShowIpIgmpInternalHostProxySgCacheResultWithNulls,
    )


class Route(TypedDict, total=False):
    """RPF interface when resolved."""

    rpf_iif: InterfaceName


class Context(TypedDict):
    """Route count and incoming interface by group and source."""

    count: NotRequired[int]
    groups: dict[GroupAddress, dict[SourceAddress, Route]]


class ShowIpIgmpInternalHostProxySgCacheResult(TypedDict):
    """IGMP proxy routes by context."""

    total_host_proxy_routes: NotRequired[int]
    contexts: dict[VrfName, Context]


_CONTEXT = rf"IGMP Host proxy routes for context (\S+) count: ({NUMBER})"
_ROUTE = re.compile(
    rf"({IPV4_ADDRESS})\s+({IPV4_ADDRESS})(?:\s+({INTERFACE_NAME}|{MISSING}))?"
)


def _context(header: re.Match[str], body: list[str]) -> Context:
    context = Context(groups={})
    if present(header[2]):
        context["count"] = int(header[2])
    for row in body[1:]:
        if not (m := _ROUTE.fullmatch(row)):
            raise ValueError(f"Invalid SG route: {row}")
        route: Route = {}
        if present(m[3]):
            route["rpf_iif"] = interface_name(m[3])
        insert(
            context["groups"].setdefault(m[1], {}),
            m[2],
            route,
            row,
        )
    if context.get("count") and not context["groups"]:
        raise ValueError(f"Missing proxy routes: {header[0]}")
    return context


@register(OS.CISCO_NXOS, "show ip igmp internal host-proxy sg-cache")
class ShowIpIgmpInternalHostProxySgCacheParser(
    BaseParser[
        ShowIpIgmpInternalHostProxySgCacheResult,
        "ShowIpIgmpInternalHostProxySgCacheResultWithNulls",
    ]
):
    """Parse IGMP host proxy route counts."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.MULTICAST})

    @classmethod
    def parse(cls, output: str) -> ShowIpIgmpInternalHostProxySgCacheResult:
        """Parse the CLI output."""
        rows = lines(output, "show ip igmp internal host-proxy sg-cache")
        first = next(rows, "")
        if not (
            total := re.fullmatch(rf"IGMP Total Host proxy routes: ({NUMBER})", first)
        ):
            raise ValueError(f"Expected host proxy total: {first}")
        result = ShowIpIgmpInternalHostProxySgCacheResult(contexts={})
        if present(total[1]):
            result["total_host_proxy_routes"] = int(total[1])
        if result.get("total_host_proxy_routes") == 0:
            if extra := next(rows, ""):
                raise ValueError(f"Unexpected data after zero routes: {extra}")
            return result
        for header, body in blocks(rows, _CONTEXT):
            if (
                not body
                or " ".join(body[0].split()) != "Group Address Source Address RPF iif"
            ):
                raise ValueError(f"Expected SG columns: {body[:1]}")
            context = _context(header, body)
            insert(result["contexts"], header[1], context, header[0])
        return result
