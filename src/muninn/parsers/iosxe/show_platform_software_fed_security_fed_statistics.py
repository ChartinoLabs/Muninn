"""Parse IOS-XE FED ARP, DHCP, and SISF packet statistics."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_access import (
    column_rows,
    fed_lines,
    heading,
    values,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_statistics import (
        ShowPlatformSoftwareFedSecurityFedStatisticsResultWithNulls,
    )


PuntName = Annotated[str, SchemaDoc("Punt entry name.")]
PuntOid = Annotated[str, SchemaDoc("Punt entry object ID.")]


class PuntEntry(TypedDict, total=False):
    """Packet hits for a punt entry."""

    packet_hits: int


class ShowPlatformSoftwareFedSecurityFedStatisticsResult(TypedDict):
    """Entries by name and object ID across all ASICs."""

    punt_entries: dict[PuntName, dict[PuntOid, PuntEntry]]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed arp statistics"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed arp statistics"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed arp-snoop statistics"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed arp-snoop statistics"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security dhcp statistics"
    ),
    doc_template=(
        "show platform software fed switch <switch> security dhcp statistics"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed sisf statistics"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed sisf statistics"
    ),
)
class ShowPlatformSoftwareFedSecurityFedStatisticsParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedStatisticsResult,
        "ShowPlatformSoftwareFedSecurityFedStatisticsResultWithNulls",
    ]
):
    """Parse FED ARP, DHCP, and SISF packet statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ARP, ParserTag.DHCP}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSecurityFedStatisticsResult:
        """Read ARP, DHCP, and SISF packet statistics."""
        lines = fed_lines(output)
        if lines.take(r"FED (?:ARP SNOOPING|SISF) STATISTICS\s*:"):
            lines.expect("Punject Punt Entries")
        starts = heading(lines, "Name OID Packets Hits")
        result = ShowPlatformSoftwareFedSecurityFedStatisticsResult(punt_entries={})
        for row in column_rows(
            lines, rf"(.+?)\s+(\d+)\s+(?P<packet_hits>{NUMBER})", starts
        ):
            entries = result["punt_entries"].setdefault(row[1], {})
            add(entries, row[2], cast(PuntEntry, values(row, "packet_hits")), row[0])
        lines.take("Other stats")
        lines.finish()
        return result
