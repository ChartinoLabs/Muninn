"""Parser for 'show nat66 prefix' on IOS-XE."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    IPV6_PREFIX,
    NUMBER,
    insert,
    match_row,
    numbers,
    table_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat66_prefix import ShowNat66PrefixResultWithNulls


PrefixId = Annotated[str, SchemaDoc("NAT66 prefix ID.")]


class Nat66Prefix(TypedDict):
    """Inside and outside prefixes for one mapping."""

    inside: str
    outside: str


class ShowNat66PrefixResult(TypedDict):
    """Configured counts and NAT66 prefixes by ID, scoped to VRF when printed."""

    prefixes_configured: NotRequired[int]
    ra_prefixes_configured: NotRequired[int]
    prefixes: NotRequired[dict[PrefixId, Nat66Prefix]]
    vrfs: NotRequired[dict[VrfName, dict[PrefixId, Nat66Prefix]]]


_COUNT = re.compile(rf"Prefixes configured:\s*({NUMBER})")
_RA_COUNT = re.compile(rf"RA Prefixes configured:\s*({NUMBER})")
_PREFIX = re.compile(
    rf"Id:\s*(\d+)\s+Inside\s+({IPV6_PREFIX})\s+Outside\s+({IPV6_PREFIX})(?:\s+vrf\s+(\S+))?"
)


@register(OS.CISCO_IOSXE, "show nat66 prefix")
class ShowNat66PrefixParser(
    BaseParser[ShowNat66PrefixResult, "ShowNat66PrefixResultWithNulls"]
):
    """Parse 'show nat66 prefix' output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat66PrefixResult:
        """Read inside and outside prefixes and the two configured counts."""
        lines = table_lines(output, "NAT66 Prefixes", wrap_before=r"vrf\s")
        count = match_row(_COUNT, next(lines, ""))[1]
        ra_count = match_row(_RA_COUNT, next(lines, ""))[1]
        result = ShowNat66PrefixResult(
            **numbers(prefixes_configured=count, ra_prefixes_configured=ra_count)
        )
        for line in lines:
            identifier, inside, outside, vrf = match_row(_PREFIX, line).groups()
            if vrf:
                entries = result.setdefault("vrfs", {}).setdefault(vrf, {})
            else:
                entries = result.setdefault("prefixes", {})
            insert(
                entries, identifier, Nat66Prefix(inside=inside, outside=outside), line
            )
        if "prefixes" not in result and "vrfs" not in result:
            if count != "0" or ra_count != "0":
                raise ValueError("No NAT66 prefixes found")
            result["prefixes"] = {}
        return result
