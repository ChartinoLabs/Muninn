"""Parser for 'show nat64 prefix stateful static-routes' on IOS-XE."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    IPV6_PREFIX,
    NUMBER,
    continuation,
    insert,
    match_row,
    numbers,
    table_lines,
)
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_prefix_stateful_static_routes import (
        ShowNat64PrefixStatefulStaticRoutesResultWithNulls,
    )


class StaticRoute(TypedDict):
    """Reference count for a stateful prefix."""

    static_route_refcount: NotRequired[int]


class ShowNat64PrefixStatefulStaticRoutesResult(TypedDict):
    """Stateful prefixes with and without an explicit VRF."""

    prefixes: NotRequired[dict[Prefix, StaticRoute]]
    vrfs: NotRequired[dict[VrfName, dict[Prefix, StaticRoute]]]


_PREFIX = re.compile(rf"({IPV6_PREFIX})(?:\s+vrf\s+(\S+))?")
_COUNT = re.compile(NUMBER)


@register(
    OS.CISCO_IOSXE,
    rf"show nat64 prefix stateful static-routes prefix (?P<prefix>{IPV6_PREFIX})"
    r"(?: vrf (?P<vrf>[^\s|]+))?",
    doc_template="show nat64 prefix stateful static-routes prefix <prefix> [vrf <vrf>]",
)
@register(OS.CISCO_IOSXE, "show nat64 prefix stateful static-routes")
class ShowNat64PrefixStatefulStaticRoutesParser(
    BaseParser[
        ShowNat64PrefixStatefulStaticRoutesResult,
        "ShowNat64PrefixStatefulStaticRoutesResultWithNulls",
    ]
):
    """Parse 'show nat64 prefix stateful static-routes' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowNat64PrefixStatefulStaticRoutesResult:
        """Read static route reference counts by prefix and VRF."""
        lines = table_lines(
            output,
            "Stateful Prefixes",
            "NAT64 Prefix",
            "Static Route Ref-Count",
            "Static Route Ref-Count VRF",
            wrap_before=r"vrf\s",
        )
        result = ShowNat64PrefixStatefulStaticRoutesResult()
        for line in lines:
            prefix, vrf = match_row(_PREFIX, line).groups()
            count = continuation(lines, line, _COUNT)
            if vrf:
                entries = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                entries = result.setdefault("prefixes", {})
            insert(
                entries,
                prefix,
                StaticRoute(**numbers(static_route_refcount=count[0])),
                line,
            )
        if not result:
            raise ValueError("No NAT64 static route references found")
        return result
