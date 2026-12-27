"""Parse 'snmp community print' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import named_rows
from ._print_table import table_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.snmp_community_print import (
        SnmpCommunityPrintResultWithNulls,
    )


CommunityName = Annotated[str, SchemaDoc("SNMP community name.")]


class Community(TypedDict):
    """Community address filters, security, and access settings."""

    flags: NotRequired[list[str]]
    addresses: NotRequired[list[str]]
    security: str
    read_access: bool
    write_access: bool


class SnmpCommunityPrintResult(TypedDict):
    """SNMP communities keyed by name."""

    communities: dict[CommunityName, Community]


@register(OS.MIKROTIK_ROUTEROS, "snmp community print without-paging")
@register(OS.MIKROTIK_ROUTEROS, "snmp community print")
class SnmpCommunityPrintParser(
    BaseParser[SnmpCommunityPrintResult, "SnmpCommunityPrintResultWithNulls"]
):
    """Read SNMP community permissions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> SnmpCommunityPrintResult:
        """Parse 'snmp community print' output."""
        rows = table_rows(output, "# NAME ADDRESSES SECURITY READ-ACCESS WRITE-ACCESS")
        return {"communities": named_rows(rows, Community)}
