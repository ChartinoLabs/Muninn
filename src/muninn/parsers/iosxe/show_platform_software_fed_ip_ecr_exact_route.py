"""Parse IOS-XE FED ECR destination ports."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fed_access import fed_lines
from ._fields import is_placeholder

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_ip_ecr_exact_route import (
        ShowFedIpEcrExactRouteResultWithNulls,
    )


class ShowFedIpEcrExactRouteResult(TypedDict):
    """ECR exact-route destination port."""

    dest_port: str


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) ip ecr exact-route "
    r"(?P<sourceip>[^\s|]+) (?P<destinationip>[^\s|]+)",
    doc_template="show platform software fed switch <switch> ip ecr exact-route "
    "<sourceip> <destinationip>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) (?P<ip_type>ip|ipv6) "
    r"ecr exact-route (?P<sourceip>[^\s|]+) (?P<destinationip>[^\s|]+) "
    r"(?P<sourceport>[^\s|]+) (?P<destinationport>[^\s|]+) (?P<protocol>[^\s|]+)",
    doc_template="show platform software fed switch <switch> <ip-type> ecr "
    "exact-route <sourceip> <destinationip> <sourceport> "
    "<destinationport> <protocol>",
)
class ShowFedIpEcrExactRouteParser(
    BaseParser[ShowFedIpEcrExactRouteResult, "ShowFedIpEcrExactRouteResultWithNulls"]
):
    """Parse FED ECR destination ports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ROUTING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowFedIpEcrExactRouteResult:
        """Read ECR destination ports."""
        lines = fed_lines(output)
        row = lines.expect(r"Dest Port:\s*(\S+)")
        port = row[1]
        if is_placeholder(port):
            raise ValueError(f"Missing ECR destination: {row[0]}")
        lines.finish()
        return {"dest_port": canonical_interface_name(port, os=OS.CISCO_IOSXE)}
