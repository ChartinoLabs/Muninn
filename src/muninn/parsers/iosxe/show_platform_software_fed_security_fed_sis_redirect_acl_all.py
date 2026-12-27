"""Parse IOS-XE FED SIS redirect ACL statistics."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fed_access import (
    HEX,
    column_rows,
    fed_lines,
    heading,
    table_rows,
    values,
)
from muninn.parsers.iosxe._fields import add
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_sis_redirect_acl_all import (  # noqa: E501
        ShowPlatformSoftwareFedSecurityFedSisRedirectAclAllResultWithNulls,
    )


AclId = Annotated[str, SchemaDoc("Redirect ACL ID.")]


class Ace(TypedDict, total=False):
    """Redirect destination, statistics handle and counters."""

    firewall_id: str
    stats_handle: str
    frame_count: int
    hw_stats: int


class ShowPlatformSoftwareFedSecurityFedSisRedirectAclAllResult(TypedDict):
    """Redirect ACLs by ACL ID and sequence number, with printed totals."""

    acls: dict[AclId, dict[SequenceNumber, Ace]]
    number_of_aces: NotRequired[int]
    number_of_acls: NotRequired[int]


_ACE = (
    rf"(\d+)\s+(\d+)\s+(?P<firewall_id>{NUMBER})\s+(?P<stats_handle>{HEX}|{PLACEHOLDER})"
    rf"\s+(?P<frame_count>{NUMBER})\s+(?P<hw_stats>{NUMBER})"
)


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"security-fed sis-redirect acl all"
    ),
    doc_template=(
        "show platform software fed <mode> security-fed sis-redirect acl all"
    ),
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed sis-redirect acl all"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed sis-redirect acl all"
    ),
)
class ShowPlatformSoftwareFedSecurityFedSisRedirectAclAllParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedSisRedirectAclAllResult,
        "ShowPlatformSoftwareFedSecurityFedSisRedirectAclAllResultWithNulls",
    ]
):
    """Parse FED SIS redirect ACL statistics."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ACL}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedSecurityFedSisRedirectAclAllResult:
        """Read SIS redirect ACL statistics."""
        lines = fed_lines(output)
        result = ShowPlatformSoftwareFedSecurityFedSisRedirectAclAllResult(acls={})
        for _ in table_rows(lines, r"-+"):
            starts = heading(
                lines,
                "| ACL ID | Seq no | Firewall ID | Stats Handle | "
                "Frame Count | Hw-Stats |",
            )
            for row in column_rows(lines, _ACE, starts):
                entries = result["acls"].setdefault(row[1], {})
                add(
                    entries,
                    row[2],
                    cast(Ace, values(row, "frame_count", "hw_stats")),
                    row[0],
                )
            lines.expect(r"-+")
        if (aces := lines.number(r"Number of ACE's:\s*(.+)")) is not None:
            result["number_of_aces"] = aces
        if (acls := lines.number(r"Number of ACL's:\s*(.+)")) is not None:
            result["number_of_acls"] = acls
        lines.finish()
        return result
