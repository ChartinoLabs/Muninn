"""Parse IOS-XE FED IP source guard bindings."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_access import fed_lines, heading, table_rows, values
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import ClientMac
from muninn.patterns import IPV4_ADDRESS, MAC_ADDRESS_COLON
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_ipsg_if_id import (
        ShowPlatformSoftwareFedSecurityFedIpsgIfIdResultWithNulls,
    )


IpAddress = Annotated[str, SchemaDoc("Bound IPv4 address.")]


class Binding(TypedDict, total=False):
    """IP and MAC handles."""

    ip_handle: str
    mac_handle: str


class ShowPlatformSoftwareFedSecurityFedIpsgIfIdResult(TypedDict):
    """IP source guard bindings by address and MAC."""

    bindings: dict[IpAddress, dict[ClientMac, Binding]]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed (?P<mode>active|standby) "
        r"security-fed ipsg if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template="show platform software fed <mode> security-fed ipsg if-id <if-id>",
)
@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed ipsg if-id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> security-fed ipsg if-id <if-id>"
    ),
)
class ShowPlatformSoftwareFedSecurityFedIpsgIfIdParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedIpsgIfIdResult,
        "ShowPlatformSoftwareFedSecurityFedIpsgIfIdResultWithNulls",
    ]
):
    """Parse FED IP source guard bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSecurityFedIpsgIfIdResult:
        """Read IP source guard bindings."""
        lines = fed_lines(output)
        heading(lines, "IP Handle Mac Handle", r"=+")
        pattern = (
            rf"({IPV4_ADDRESS})(?:\s+(?P<ip_handle>{NUMBER}))?"
            rf"\s+({MAC_ADDRESS_COLON})(?:\s+(?P<mac_handle>{NUMBER}))?"
        )
        result = ShowPlatformSoftwareFedSecurityFedIpsgIfIdResult(bindings={})
        for row in table_rows(lines, pattern):
            add(
                result["bindings"].setdefault(row[1], {}),
                row[3],
                cast(Binding, values(row)),
                row[0],
            )
        lines.finish()
        return result
