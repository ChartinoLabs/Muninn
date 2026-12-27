"""Parse IOS-XE FED authentication ACL summaries."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_access import (
    AsicId,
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
    from muninn.nulls.iosxe.show_platform_software_fed_access_security_auth_acl_summary import (  # noqa: E501
        ShowPlatformSoftwareFedAccessSecurityAuthAclSummaryResultWithNulls,
    )


AuthBehavior = Annotated[str, SchemaDoc("Authorization behavior.")]


class AuthAcl(TypedDict, total=False):
    """ACL object IDs and packet drops for each protocol."""

    ipv4_acl_oid: str
    ipv4_drop_count: int
    ipv6_acl_oid: str
    ipv6_drop_count: int
    mac_acl_oid: str
    mac_drop_count: int


class ShowPlatformSoftwareFedAccessSecurityAuthAclSummaryResult(TypedDict):
    """Authorization ACLs by ASIC and behavior."""

    asics: dict[AsicId, dict[AuthBehavior, AuthAcl]]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"access-security auth-acl summary"
    ),
    doc_template=(
        "show platform software fed switch <switch> access-security auth-acl summary"
    ),
)
class ShowPlatformSoftwareFedAccessSecurityAuthAclSummaryParser(
    BaseParser[
        ShowPlatformSoftwareFedAccessSecurityAuthAclSummaryResult,
        "ShowPlatformSoftwareFedAccessSecurityAuthAclSummaryResultWithNulls",
    ]
):
    """Parse FED authentication ACL summaries."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.ACL}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformSoftwareFedAccessSecurityAuthAclSummaryResult:
        """Read authentication ACL summaries."""
        lines = fed_lines(output)
        starts = heading(
            lines,
            "Asic Auth-Behavior IPv4-Acl-Oid Drop-Count IPv6-Acl-Oid Drop-Count "
            "Mac-Acl-Oid Drop-Count",
        )
        pattern = (
            rf"(\d+)\s+(\S+)\s+(?P<ipv4_acl_oid>{NUMBER})\s+(?P<ipv4_drop_count>{NUMBER})"
            rf"\s+(?P<ipv6_acl_oid>{NUMBER})\s+(?P<ipv6_drop_count>{NUMBER})"
            rf"\s+(?P<mac_acl_oid>{NUMBER})\s+(?P<mac_drop_count>{NUMBER})"
        )
        result = ShowPlatformSoftwareFedAccessSecurityAuthAclSummaryResult(asics={})
        for row in column_rows(lines, pattern, starts):
            fields = values(row, "ipv4_drop_count", "ipv6_drop_count", "mac_drop_count")
            add(
                result["asics"].setdefault(row[1], {}),
                row[2],
                cast(AuthAcl, fields),
                row[0],
            )
        lines.finish()
        return result
