"""Parse IOS-XE punt ACL counters by ASIC and counter OID."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fed_punt import HEX, Asic, report, table, values
from ._fields import CELL, add

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_punt_acl_statistics import (
        ShowPlatformSoftwareFedPuntAclStatisticsResultWithNulls,
    )

CounterOid = Annotated[str, SchemaDoc("Counter object ID.")]


class Counter(TypedDict, total=False):
    """ACL set, object ID, name, and hit count."""

    acl_set: str
    acl_oid: str
    name: str
    packet_hits: int


class ShowPlatformSoftwareFedPuntAclStatisticsResult(TypedDict):
    """Punt ACL counters by ASIC and counter OID."""

    asics: dict[Asic, dict[CounterOid, Counter]]


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) punt acl statistics",
    doc_template="show platform software fed switch <switch> punt acl statistics",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed (?P<mode>active|standby) punt acl statistics",
    doc_template="show platform software fed <mode> punt acl statistics",
)
class ShowPlatformSoftwareFedPuntAclStatisticsParser(
    BaseParser[
        ShowPlatformSoftwareFedPuntAclStatisticsResult,
        "ShowPlatformSoftwareFedPuntAclStatisticsResultWithNulls",
    ]
):
    """Parse punt ACL counters by ASIC and counter OID."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedPuntAclStatisticsResult:
        """Read punt ACL counters by ASIC and counter OID."""
        lines = report(output)
        lines.expect("Punt ACL Counter Entries")
        lines.expect(r"Asic\s+AclSet\s+ACL OID\s+Name\s+Counter OID\s+Packets Hits")
        result = ShowPlatformSoftwareFedPuntAclStatisticsResult(asics={})
        for row in table(
            lines,
            rf"(\d+)\s+(?P<acl_set>{CELL})\s+(?P<acl_oid>{HEX})\s+"
            rf"(?P<name>.+?)\s+({HEX})(?:\s+(?P<packet_hits>{CELL}))?",
        ):
            entry = cast(Counter, values(row, "packet_hits"))
            add(result["asics"].setdefault(row[1], {}), row[5], entry, row[0])
        return result
