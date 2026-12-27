"""Parse 'ip dns cache print terse' on MikroTik RouterOS."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._print_rows import add, entry, identifier, print_rows

if TYPE_CHECKING:
    from muninn.nulls.mikrotik_routeros.ip_dns_cache_print_terse import (
        IpDnsCachePrintTerseResultWithNulls,
    )


DomainName = Annotated[str, SchemaDoc("DNS name.")]
RecordType = Annotated[str, SchemaDoc("DNS record type.")]
RecordData = Annotated[str, SchemaDoc("Record data for this name and type.")]


class Record(TypedDict):
    """Remaining cache lifetime with printed units."""

    ttl: NotRequired[str]


class IpDnsCachePrintTerseResult(TypedDict):
    """Cached DNS records by name, record type, and data."""

    records: dict[DomainName, dict[RecordType, dict[RecordData, Record]]]


@register(OS.MIKROTIK_ROUTEROS, "ip dns cache print terse without-paging")
@register(OS.MIKROTIK_ROUTEROS, "ip dns cache print terse")
class IpDnsCachePrintTerseParser(
    BaseParser[IpDnsCachePrintTerseResult, "IpDnsCachePrintTerseResultWithNulls"]
):
    """Read cached DNS records by name, record type, and data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> IpDnsCachePrintTerseResult:
        """Parse 'ip dns cache print terse' output."""
        records: dict[str, dict[str, dict[str, Record]]] = {}
        for line, fields in print_rows(output):
            name = identifier(fields, "name", line)
            kind = identifier(fields, "type", line)
            data = identifier(fields, "data", line)
            answers = records.setdefault(name, {}).setdefault(kind, {})
            add(answers, data, entry(Record, fields, line), line)
        if not records:
            raise ValueError("No DNS records found")
        return {"records": records}
