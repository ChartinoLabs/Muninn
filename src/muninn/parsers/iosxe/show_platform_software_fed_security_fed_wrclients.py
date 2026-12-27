"""Parse IOS-XE FED wireless client access policies."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fed_access import (
    HEX,
    column_rows,
    fed_lines,
    heading,
    values,
)
from muninn.parsers.iosxe._fields import CELL, add
from muninn.parsers.iosxe._security import ClientMac
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_security_fed_wrclients import (
        ShowPlatformSoftwareFedSecurityFedWrclientsResultWithNulls,
    )


ClientIfId = Annotated[str, SchemaDoc("Client interface ID.")]


class Client(TypedDict, total=False):
    """Host behavior and CGACL names."""

    host_mode: str
    auth_behavior: str
    ipv4_cgacl_name: str
    ipv6_cgacl_name: str


class ShowPlatformSoftwareFedSecurityFedWrclientsResult(TypedDict):
    """Clients by interface ID and MAC address."""

    clients: dict[ClientIfId, dict[ClientMac, Client]]


@register(
    OS.CISCO_IOSXE,
    (
        r"show platform software fed switch (?P<switch>[^\s|]+) "
        r"security-fed wrclients if_id (?P<if_id>[^\s|]+)"
    ),
    doc_template=(
        "show platform software fed switch <switch> "
        "security-fed wrclients if_id <if-id>"
    ),
)
class ShowPlatformSoftwareFedSecurityFedWrclientsParser(
    BaseParser[
        ShowPlatformSoftwareFedSecurityFedWrclientsResult,
        "ShowPlatformSoftwareFedSecurityFedWrclientsResultWithNulls",
    ]
):
    """Parse FED wireless client access policies."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY, ParserTag.WIRELESS}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedSecurityFedWrclientsResult:
        """Read wireless client access policies."""
        lines = fed_lines(output)
        starts = heading(
            lines,
            "Client-Ifid MAC Host-Mode Auth-Behavior IPv4-CGACL-Name IPv6-CGACL-Name",
        )
        result = ShowPlatformSoftwareFedSecurityFedWrclientsResult(clients={})
        pattern = (
            rf"({HEX})\s+({MAC_ADDRESS})\s+(?P<host_mode>{CELL})\s+(?P<auth_behavior>{CELL})"
            rf"\s+(?P<ipv4_cgacl_name>{CELL})\s+(?P<ipv6_cgacl_name>{CELL})"
        )
        for row in column_rows(lines, pattern, starts):
            clients = result["clients"].setdefault(row[1], {})
            add(clients, row[2], cast(Client, values(row)), row[0])
        lines.finish()
        return result
