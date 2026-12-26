"""Parse 'show ip nat max' on NX-OS."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._routing import fields, lines_of
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_ip_nat_max import ShowIpNatMaxResultWithNulls


class ShowIpNatMaxResult(TypedDict, total=False):
    """NAT translation limits and counts."""

    max_dyn_translations: int
    max_all_host: int
    no_static: int
    no_dyn: int
    no_dyn_icmp: int


_FIELDS = (
    r"Max Dyn Translations:\s*(?P<max_dyn_translations>.+)",
    r"Max all-host:\s*(?P<max_all_host>.+)",
    r"No\.Static:\s*(?P<no_static>.+)",
    r"No\.Dyn:\s*(?P<no_dyn>.+)",
    r"No\.Dyn-ICMP:\s*(?P<no_dyn_icmp>.+)",
)


@register(OS.CISCO_NXOS, "show ip nat max")
class ShowIpNatMaxParser(BaseParser[ShowIpNatMaxResult, "ShowIpNatMaxResultWithNulls"]):
    """Parse 'show ip nat max' on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowIpNatMaxResult:
        """Parse 'show ip nat max' output."""
        rows = lines_of(output)
        if not rows or rows[0] != "IP NAT Max values":
            raise ValueError(f"Expected NAT max heading: {rows[:1]}")
        data = [row for row in rows[1:] if not re.fullmatch("=+", row)]
        if not data:
            raise ValueError("Missing NAT max values")
        return cast(
            ShowIpNatMaxResult,
            fields(
                data,
                _FIELDS,
                **{key: int for key in ShowIpNatMaxResult.__annotations__},
            ),
        )
