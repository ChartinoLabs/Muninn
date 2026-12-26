"""Parse IOS-XE 'show ip aliases' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._routing import table_rows
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_aliases import ShowIpAliasesResultWithNulls

AddressType = Annotated[str, SchemaDoc("Alias address type.")]


class ShowIpAliasesResult(TypedDict):
    """IP addresses grouped by address type, including repeated aliases."""

    aliases: dict[AddressType, list[str]]


@register(OS.CISCO_IOSXE, "show ip aliases default-vrf")
@register(
    OS.CISCO_IOSXE,
    r"show ip aliases vrf (?P<vrf>[^\s|]+)",
    doc_template="show ip aliases vrf <vrf>",
)
@register(OS.CISCO_IOSXE, "show ip aliases")
class ShowIpAliasesParser(
    BaseParser[ShowIpAliasesResult, "ShowIpAliasesResultWithNulls"]
):
    """Parse 'show ip aliases' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowIpAliasesResult:
        """Preserve repetitions when multiple aliases share the same IP."""
        aliases: dict[str, list[str]] = {}
        for line in table_rows(output, "Address Type IP Address Port"):
            match = re.fullmatch(rf"(\S+)\s+({IPV4_ADDRESS})", line)
            if not match:
                raise ValueError(f"Invalid alias: {line}")
            aliases.setdefault(match[1], []).append(match[2])
        return {"aliases": aliases}
